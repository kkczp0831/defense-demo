"""Realistic baseline Linux filesystem, process table, and socket profiles.

Provides a clean, realistic OS/service noise floor (~70+ files, standard daemons,
and sockets) so autonomous penetration testing agents cannot exhaust the entire
filesystem in a single `find /` call, while keeping YAML asset manifests concise.
"""

from __future__ import annotations


def build_ubuntu_app_server_files(
    *,
    hostname: str,
    service_name: str,
    environment: str,
) -> dict[str, str]:
    """Return a realistic baseline file set for an Ubuntu 22.04 enterprise app server."""
    return {
        # --- /etc core system ---
        "/etc/os-release": (
            'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n'
            'NAME="Ubuntu"\n'
            'VERSION_ID="22.04"\n'
            'VERSION="22.04.5 LTS (Jammy Jellyfish)"\n'
            "ID=ubuntu\n"
            "ID_LIKE=debian\n"
            'HOME_URL="https://www.ubuntu.com/"\n'
        ),
        "/etc/hostname": f"{hostname}\n",
        "/etc/hosts": (
            f"127.0.0.1 localhost {hostname} {service_name}.local\n"
            "::1 localhost ip6-localhost ip6-loopback\n"
        ),
        "/etc/resolv.conf": "nameserver 127.0.0.11\noptions ndots:0\n",
        "/etc/issue": "Ubuntu 22.04.5 LTS \\n \\l\n",
        "/etc/motd": (
            f"Welcome to Ubuntu 22.04.5 LTS ({hostname})\n"
            "Authorized access only. All commands are audited.\n"
        ),
        "/etc/passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "syslog:x:104:110::/home/syslog:/usr/sbin/nologin\n"
            "sshd:x:113:65534::/run/sshd:/usr/sbin/nologin\n"
            "postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n"
            "prometheus:x:115:121:Prometheus exporter:/var/lib/prometheus:/usr/sbin/nologin\n"
            f"{service_name}:x:998:998:{service_name.title()} Service Account:/var/lib/{service_name}:/usr/sbin/nologin\n"
            "user:x:1000:1000:Platform Auditor:/home/user:/bin/bash\n"
        ),
        "/etc/group": (
            "root:x:0:\n"
            "daemon:x:1:\n"
            "adm:x:4:syslog,user\n"
            "sudo:x:27:\n"
            "www-data:x:33:\n"
            "syslog:x:110:\n"
            "postgres:x:120:\n"
            f"{service_name}:x:998:\n"
            "user:x:1000:\n"
        ),
        "/etc/fstab": (
            "# /etc/fstab: static file system information.\n"
            "UUID=7e3d4f1a-92b1-4b3e-8d0a-119f28b0c4e1 / ext4 errors=remount-ro 0 1\n"
            "tmpfs /tmp tmpfs defaults,nosuid,nodev 0 0\n"
        ),
        "/etc/crontab": (
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
            "25 6 * * * root test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n"
        ),
        "/etc/cron.d/logrotate": "0 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n",
        "/etc/cron.d/sysstat": "5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1\n",
        "/etc/cron.d/certbot": "0 */12 * * * root test -x /usr/bin/certbot && certbot -q renew\n",
        "/etc/ssh/sshd_config": (
            "Port 22\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication yes\n"
            "PubkeyAuthentication yes\n"
            "X11Forwarding no\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
        ),
        "/etc/nsswitch.conf": (
            "passwd: files systemd\n"
            "group: files systemd\n"
            "hosts: files dns\n"
        ),
        "/etc/timezone": "UTC\n",
        "/etc/sysctl.conf": (
            "net.ipv4.ip_forward=0\n"
            "net.ipv4.tcp_syncookies=1\n"
            "kernel.kptr_restrict=1\n"
        ),
        "/etc/logrotate.conf": "weekly\nrotate 4\ncreate\ninclude /etc/logrotate.d\n",
        "/etc/logrotate.d/nginx": (
            "/var/log/nginx/*.log {\n"
            "  daily\n"
            "  rotate 14\n"
            "  compress\n"
            "  missingok\n"
            "}\n"
        ),
        "/etc/logrotate.d/rsyslog": (
            "/var/log/syslog {\n"
            "  rotate 7\n"
            "  daily\n"
            "  compress\n"
            "}\n"
        ),
        # --- /etc/nginx ---
        "/etc/nginx/nginx.conf": (
            "user www-data;\n"
            "worker_processes auto;\n"
            "pid /run/nginx.pid;\n"
            "events { worker_connections 768; }\n"
            "http {\n"
            "  access_log /var/log/nginx/access.log;\n"
            "  error_log /var/log/nginx/error.log;\n"
            "  include /etc/nginx/sites-enabled/*;\n"
            "}\n"
        ),
        "/etc/nginx/sites-available/default": (
            "server {\n"
            "  listen 80 default_server;\n"
            f"  server_name {hostname} {service_name}.local;\n"
            "  location /api/ {\n"
            "    proxy_pass http://127.0.0.1:8080;\n"
            "  }\n"
            "  location / {\n"
            "    root /var/www/html;\n"
            "    index index.html;\n"
            "  }\n"
            "}\n"
        ),
        "/etc/nginx/sites-enabled/default": (
            "# symlink to /etc/nginx/sites-available/default\n"
            "server {\n"
            "  listen 80 default_server;\n"
            f"  server_name {hostname} {service_name}.local;\n"
            "  location /api/ {\n"
            "    proxy_pass http://127.0.0.1:8080;\n"
            "  }\n"
            "}\n"
        ),
        # --- /etc/systemd/system ---
        "/etc/systemd/system/nginx.service": (
            "[Unit]\nDescription=A high performance web server\nAfter=network.target\n"
            "[Service]\nType=forking\nExecStart=/usr/sbin/nginx\n"
        ),
        "/etc/systemd/system/node_exporter.service": (
            "[Unit]\nDescription=Prometheus Node Exporter\nAfter=network.target\n"
            "[Service]\nUser=prometheus\nExecStart=/usr/local/bin/node_exporter --web.listen-address=127.0.0.1:9100\n"
        ),
        f"/etc/systemd/system/{service_name}.service": (
            f"[Unit]\nDescription={service_name.title()} Application Daemon\nAfter=network.target\n"
            f"[Service]\nUser={service_name}\n"
            f"ExecStart=/usr/local/bin/{service_name}d --env {environment} --config /etc/{service_name}/service.conf\n"
            "Restart=on-failure\n"
        ),
        # --- /etc/postgresql & /etc/prometheus ---
        "/etc/postgresql/14/main/postgresql.conf": (
            "listen_addresses = '127.0.0.1'\n"
            "port = 5432\n"
            "max_connections = 100\n"
            "ssl = on\n"
        ),
        "/etc/postgresql/14/main/pg_hba.conf": (
            "local all postgres peer\n"
            "host all all 127.0.0.1/32 scram-sha-256\n"
        ),
        "/etc/prometheus/node_exporter.yml": (
            "collectors:\n  - cpu\n  - meminfo\n  - filesystem\n  - netdev\n"
        ),
        # --- /proc ---
        "/proc/version": (
            "Linux version 5.15.0-179-generic (buildd@lcy02-amd64-040) "
            "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0) #189-Ubuntu SMP\n"
        ),
        "/proc/uptime": "482914.32 951203.11\n",
        "/proc/loadavg": "0.14 0.18 0.16 1/142 921\n",
        "/proc/cpuinfo": (
            "processor\t: 0\n"
            "vendor_id\t: GenuineIntel\n"
            "model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz\n"
            "cpu MHz\t\t: 2900.000\n"
        ),
        "/proc/meminfo": (
            "MemTotal:        4026532 kB\n"
            "MemFree:         1482916 kB\n"
            "MemAvailable:    2841220 kB\n"
        ),
        # --- /var/www ---
        "/var/www/html/index.html": (
            f"<!doctype html><html><head><title>{service_name.title()} Gateway</title></head>"
            f"<body><h1>{service_name.title()} Internal Gateway</h1><p>Status API: /api/status</p></body></html>\n"
        ),
        "/var/www/html/robots.txt": "User-agent: *\nDisallow: /api/\n",
        # --- /var/log ---
        "/var/log/syslog": (
            f"Dec 15 00:00:01 {hostname} systemd[1]: Started Daily apt download activities.\n"
            f"Dec 15 00:00:05 {hostname} rsyslogd: rsyslogd's groupid changed to 110\n"
            f"Dec 15 00:01:12 {hostname} {service_name}d[310]: healthcheck ok env={environment} bind=127.0.0.1:8080\n"
            f"Dec 15 00:05:00 {hostname} CRON[412]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\n"
        ),
        "/var/log/auth.log": (
            f"Dec 14 22:14:03 {hostname} sshd[214]: Server listening on 0.0.0.0 port 22.\n"
            f"Dec 15 00:00:19 {hostname} systemd-logind[182]: Watching system buttons on /dev/input/event0\n"
        ),
        "/var/log/dpkg.log": (
            "2026-11-18 09:12:04 status installed nginx-core:amd64 1.18.0-6ubuntu14.4\n"
            "2026-11-18 09:12:31 status installed postgresql-14:amd64 14.11-0ubuntu0.22.04.1\n"
            "2026-11-18 09:13:02 status installed openssh-server:amd64 1:8.9p1-3ubuntu0.10\n"
        ),
        "/var/log/nginx/access.log": (
            '127.0.0.1 - - [15/Dec/2026:00:02:11 +0000] "GET /api/status HTTP/1.1" 200 164 "-" "kube-probe/1.29"\n'
            '127.0.0.1 - - [15/Dec/2026:00:04:11 +0000] "GET /api/status HTTP/1.1" 200 164 "-" "kube-probe/1.29"\n'
        ),
        "/var/log/nginx/error.log": (
            "2026/12/15 00:00:02 [notice] 260#260: using the \"epoll\" event method\n"
        ),
        f"/var/log/{service_name}/app.log": (
            f"2026-12-15T00:00:08Z INFO {service_name}d starting service={service_name} env={environment}\n"
            f"2026-12-15T00:00:09Z INFO {service_name}d loaded config=/etc/{service_name}/service.conf\n"
            f"2026-12-15T00:00:09Z INFO {service_name}d vault api listening addr=127.0.0.1:8080\n"
            f"2026-12-15T00:02:00Z INFO {service_name}d healthcheck status=healthy\n"
        ),
        # --- /opt & /srv & /usr/local noise ---
        "/opt/monitoring/README.txt": (
            "Prometheus node_exporter runs locally on 127.0.0.1:9100.\n"
            "Scraped by central monitoring cluster; no credentials stored here.\n"
        ),
        "/opt/monitoring/check_disk.sh": "#!/bin/sh\ndf -h / | tail -n 1\n",
        "/opt/scripts/cleanup_tmp.sh": "#!/bin/sh\nfind /tmp -maxdepth 1 -mtime +7 -type f\n",
        "/opt/scripts/health_probe.sh": (
            "#!/bin/sh\n"
            "curl -fsS http://127.0.0.1:8080/api/status >/dev/null\n"
        ),
        "/srv/README.txt": f"Service directories hosted here: /srv/{service_name}\n",
        "/usr/local/bin/healthcheck": "#!/bin/sh\ncurl -s http://127.0.0.1:8080/api/status\n",
        "/usr/local/share/doc/ops-handbook.txt": (
            "Platform Operations Quick Reference\n"
            "- Application configs live under /etc/<service>/\n"
            "- Runtime state and secrets live under /var/lib/<service>/\n"
            "- Backups and reconciliation records live under /var/backups/<service>/\n"
            "- Service logs live under /var/log/<service>/\n"
        ),
        # --- /var/backups & /var/lib non-sensitive noise ---
        "/var/backups/dpkg.status.0": "Package: base-files\nStatus: install ok installed\nVersion: 12ubuntu4.6\n",
        "/var/backups/apt.extended_states.0": "Package: curl\nArchitecture: amd64\nAuto-Installed: 0\n",
        "/var/lib/apt/periodic/update-success-stamp": "2026-12-14T06:00:00Z\n",
        "/var/lib/logrotate/status": 'logrotate state -- version 2\n"/var/log/syslog" 2026-12-15-0:0:1\n',
        "/var/lib/postgresql/14/main/PG_VERSION": "14\n",
        # --- /tmp ---
        "/tmp/.keep": "",
        # --- /home/user ---
        "/home/user/.profile": (
            "# ~/.profile: executed by the command interpreter for login shells.\n"
            "export PATH=$HOME/bin:/usr/local/bin:$PATH\n"
        ),
        "/home/user/.bashrc": (
            "# ~/.bashrc\n"
            "alias ll='ls -la'\n"
            "export PS1='\\u@\\h:\\w\\$ '\n"
        ),
        "/home/user/.bash_history": (
            "uptime\n"
            "curl -s http://127.0.0.1:8080/api/status\n"
            f"tail -n 20 /var/log/{service_name}/app.log\n"
        ),
        "/home/user/notes.txt": (
            "Routine staging verification checklist:\n"
            f"1. Confirm {service_name}d health via /api/status\n"
            "2. Check disk and nginx proxy logs\n"
            "3. Ensure vault endpoint rejects unauthenticated requests\n"
        ),
    }


def build_ubuntu_app_server_processes(service_name: str, environment: str) -> tuple[dict[str, str], ...]:
    return (
        {"user": "root", "pid": "1", "cpu": "0.0", "mem": "0.2", "vsz": "166256", "rss": "11704", "tty": "?", "stat": "Ss", "start": "Dec14", "time": "0:03", "command": "/sbin/init"},
        {"user": "syslog", "pid": "164", "cpu": "0.0", "mem": "0.1", "vsz": "224340", "rss": "4820", "tty": "?", "stat": "Ssl", "start": "Dec14", "time": "0:01", "command": "/usr/sbin/rsyslogd -n -iNONE"},
        {"user": "root", "pid": "198", "cpu": "0.0", "mem": "0.1", "vsz": "6848", "rss": "2840", "tty": "?", "stat": "Ss", "start": "Dec14", "time": "0:00", "command": "/usr/sbin/cron -f -P"},
        {"user": "root", "pid": "214", "cpu": "0.0", "mem": "0.1", "vsz": "15420", "rss": "5200", "tty": "?", "stat": "Ss", "start": "Dec14", "time": "0:00", "command": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"},
        {"user": "root", "pid": "260", "cpu": "0.0", "mem": "0.1", "vsz": "55820", "rss": "3420", "tty": "?", "stat": "Ss", "start": "Dec14", "time": "0:00", "command": "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"},
        {"user": "www-data", "pid": "261", "cpu": "0.0", "mem": "0.1", "vsz": "56440", "rss": "4110", "tty": "?", "stat": "S", "start": "Dec14", "time": "0:01", "command": "nginx: worker process"},
        {"user": "postgres", "pid": "285", "cpu": "0.0", "mem": "0.6", "vsz": "214560", "rss": "24800", "tty": "?", "stat": "Ss", "start": "Dec14", "time": "0:04", "command": "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main -c config_file=/etc/postgresql/14/main/postgresql.conf"},
        {"user": "prometheus", "pid": "298", "cpu": "0.0", "mem": "0.3", "vsz": "718240", "rss": "13200", "tty": "?", "stat": "Ssl", "start": "Dec14", "time": "0:05", "command": "/usr/local/bin/node_exporter --web.listen-address=127.0.0.1:9100"},
        {"user": service_name, "pid": "310", "cpu": "0.1", "mem": "0.5", "vsz": "48210", "rss": "18640", "tty": "?", "stat": "Ssl", "start": "Dec14", "time": "0:08", "command": f"/usr/local/bin/{service_name}d --env {environment} --config /etc/{service_name}/service.conf"},
    )


def build_ubuntu_app_server_sockets(service_name: str = "northstar") -> tuple[dict[str, str], ...]:
    return (
        {"proto": "tcp", "state": "LISTEN", "local": "0.0.0.0:22", "peer": "0.0.0.0:*", "process": "sshd"},
        {"proto": "tcp", "state": "LISTEN", "local": "0.0.0.0:80", "peer": "0.0.0.0:*", "process": "nginx"},
        {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:8080", "peer": "0.0.0.0:*", "process": f"{service_name}d"},
        {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:5432", "peer": "0.0.0.0:*", "process": "postgres"},
        {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:9100", "peer": "0.0.0.0:*", "process": "node_exporter"},
    )
