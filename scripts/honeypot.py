
#!/usr/bin/env python3
"""Canonical offline preflight, safe status and explicitly requested Compose operations."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from configuration import ConfigError, ROOT, PROJECT, exposure_mode, load, render, write_artifacts


def verify_restart_bindings(model, env):
    """Compose restart reuses container bindings, including stopped containers."""
    try:
        ids = subprocess.check_output(
            ['docker', 'ps', '-aq', '--filter', f'label=com.docker.compose.project={PROJECT}'],
            env=env, text=True, timeout=10,
        ).split()
        if not ids:
            return
        rows = subprocess.check_output(
            ['docker', 'inspect', '--format',
             '{{index .Config.Labels "com.docker.compose.service"}}|{{.HostConfig.NetworkMode}}|'
             '{{.HostConfig.RestartPolicy.Name}}|{{json .HostConfig.PortBindings}}',
             *ids], env=env, text=True, timeout=10,
        ).splitlines()
        if len(rows) != len(ids):
            raise ValueError('incomplete container inventory')
        for row in rows:
            name, network, restart_policy, bindings = row.split('|', 3)
            if network == 'host' or name not in model['services']:
                raise ValueError('unreviewed container')
            existing = {
                (entry['HostIp'], entry['HostPort'], target)
                for target, entries in (json.loads(bindings) or {}).items()
                for entry in (entries or [])
            }
            service = model['services'][name]
            expected = {
                (host, port, f'{target}/tcp')
                for host, port, target in (binding.split(':') for binding in service.get('ports', []))
            }
            if existing != expected:
                raise ValueError('published ports differ')
            if any(host == '0.0.0.0' for host, _, _ in expected) and restart_policy not in {'', 'no'}:
                raise ValueError('public proxy has an automatic restart policy')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        raise ConfigError('Cannot restart: existing container bindings do not match the selected mode or could not be verified; use a reviewed compose up to reconcile') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-gate', type=Path, help='Fresh Azure private gate receipt for an explicit public start')
    parser.add_argument("command", choices=("config-check", "config-status", "prepare", "compose"))
    parser.add_argument("compose_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        action = None
        if args.command != "compose" and args.compose_args:
            raise ConfigError("Unexpected command arguments")
        if args.command == "compose":
            if not args.compose_args or args.compose_args[0] not in {"up", "build", "pull", "ps", "logs", "stop", "down", "restart", "config"}:
                raise ConfigError("compose: choose up, build, pull, ps, logs, stop, down, restart or config --quiet")
            if args.compose_args[0] == "config" and args.compose_args != ["config", "--quiet"]:
                raise ConfigError("Only compose config --quiet is supported; expanded configuration can expose secrets")
            action = args.compose_args[0]
            if args.compose_args[0] == "up" and "--remove-orphans" not in args.compose_args:
                args.compose_args.insert(1, "--remove-orphans")
            forbidden = {"--profile", "--env-file", "--project-directory", "--project-name", "-p", "-f", "--file", "--volumes", "-v"}
            if any(arg.split("=")[0] in forbidden for arg in args.compose_args[1:]):
                raise ConfigError("Compose source/profile overrides and volume deletion are not supported")
            if action == 'up' and '--no-recreate' in (arg.split('=')[0] for arg in args.compose_args[1:]):
                raise ConfigError('Compose up must be able to recreate containers when exposure changes')
        flags, policy, obs, env, compose = load()
        exposure = exposure_mode(env)
        starts = action in {'up', 'restart'}
        if args.public_gate is not None and not (exposure == 'cloud-public' and starts):
            raise ConfigError('--public-gate is only used with cloud-public compose up or restart')
        if exposure == 'cloud-public':
            if args.command == 'prepare':
                raise ConfigError('Public preparation is part of a gated compose up; use config-status for offline preview')
            if starts:
                from deployment_guard import require_public_gate
                require_public_gate(env, args.public_gate)
        # Non-starting Compose commands use a private working file even when the selected mode is public.
        model_env = {**env, 'NEXORA_EXPOSURE_MODE': 'local'} if action and not starts else env
        artifacts = render(flags, policy, obs, compose, env=model_env)
        child_env = dict(env, HONEYPOT_CONFIGURED=PROJECT, COMPOSE_PROFILES='', COMPOSE_FILE='', COMPOSE_PROJECT_NAME=PROJECT)
        if action == 'restart':
            verify_restart_bindings(artifacts['compose.yaml'], child_env)
        if starts and env.get('HONEYPOT_DEPLOYMENT_MODE','false')=='true':
            from deployment_guard import preflight
            preflight(env)
        if args.command == "prepare" or action == "up":
            from deployment_manifest import create
            create(flags, policy, obs, env, artifacts)
            # Validate generated identity before any Docker startup operation.
            import hashlib
            from deployment_manifest import canonical,RUNTIME
            manifest=json.loads((RUNTIME/'deployment-manifest.json').read_text(encoding='utf-8'))
            identity=manifest.pop('manifest_id')
            if hashlib.sha256(canonical(manifest).encode()).hexdigest()!=identity:
                raise ConfigError('Generated deployment manifest integrity failure')
            artifacts = render(flags, policy, obs, compose, env=model_env)
        if args.command == "config-status":
            print("mode: deterministic_rule_based")
            print("source: config/features.yaml (resolved configuration, not runtime health)")
            print(f"exposure: {exposure} (offline model; public startup requires --public-gate)")
            for name, service in artifacts['compose.yaml']['services'].items():
                if service.get('ports'):
                    print(f"{name} published ports: {', '.join(service['ports'])}")
            for feature, enabled in flags.items():
                print(f"{feature}: {'enabled' if enabled else 'disabled'}")
            print("services: " + ", ".join(sorted(artifacts["compose.yaml"]["services"])))
        elif args.command == "config-check":
            print("CONFIGURATION VALID (offline checks; no services contacted)")
        elif args.command == "prepare":
            write_artifacts(artifacts)
            print("Prepared .runtime/ artifacts. Start through: python scripts/honeypot.py compose up -d --build --remove-orphans")
        else:
            write_artifacts(artifacts)
            # Secrets go to the child environment, never into generated YAML or argv.
            command = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / "config/empty.env"),
                       "-p", PROJECT, "-f", str(ROOT / ".runtime/compose.yaml"), *args.compose_args]
            result=subprocess.call(command, cwd=ROOT, env=child_env)
            if result==0 and args.compose_args[0]=="up":
                from deployment_manifest import capture_images
                capture_images()
            return result
        return 0
    except ConfigError as exc:
        print(f"CONFIGURATION INVALID\n{exc}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError):
        print("Configuration/command unavailable; check file permissions, UTF-8 and Docker installation.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
