from copy import deepcopy

from virtual_host import PERSONALITY, VirtualHost


def test_personality_drives_all_interfaces():
    config = deepcopy(PERSONALITY)
    config["cpu"]["cores"] = 2
    host = VirtualHost(config, hostname="alternate-db")
    assert host.run("uname -n").stdout == ["alternate-db"]
    assert host.run("cat /etc/hostname").stdout == ["alternate-db"]
    assert "CPU(s): 2" in host.run("lscpu").stdout
    assert host.run("cat /proc/cpuinfo").stdout.count("model name : " + config["cpu"]["model"]) == 2


def test_resource_inspection_and_failure_semantics():
    host = VirtualHost(PERSONALITY)
    assert host.run("ls -al /tmp").outcome == "supported"
    assert host.run("touch /tmp/Independent.txt").outcome == "supported"
    assert "Independent.txt" in host.run("ls /tmp").stdout
    assert host.run("cat /tmp/Independent.txt").stdout == []
    assert host.run("touch /etc/denied").outcome == "denied"
    assert host.run("cat /tmp/missing").outcome == "missing_resource"
    assert host.run("hostname && id").outcome == "ambiguous"
    assert host.run("ls '/tmp").outcome == "malformed"
    assert host.run("head -n 999 /etc/hostname").outcome == "limit_exceeded"
    assert host.run("sh /tmp/Independent.txt").outcome == "unsupported"
    assert "Independent.txt" not in VirtualHost(PERSONALITY).run("ls /tmp").stdout


def test_file_and_process_views_derive_from_current_resources():
    config = deepcopy(PERSONALITY)
    config["policy"]["max_resources"] = 1
    host = VirtualHost(config)
    assert host.run("wget -q -O /tmp/Witness.bin https://example.invalid/object").outcome == "supported"
    assert host.run("touch /tmp/second").outcome == "limit_exceeded"
    assert host.run("head /tmp/Witness.bin").outcome == "unknown_content"
    assert "Size: unknown" in host.run("stat /tmp/Witness.bin").stdout
    assert host.run("/tmp/Witness.bin unwanted-argument").outcome == "malformed"
    assert host.run("pgrep -x Witness.bin").exit_status == 1
    assert host.run("/tmp/Witness.bin").changes == {"effect": "assumed_process_recorded"}
    [lookup] = host.run("pgrep -a Witness.bin").stdout
    assert lookup in host.run("ps -ef").stdout[-1].replace(" 1130 S ", " ")
