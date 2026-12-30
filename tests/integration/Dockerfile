# A throwaway Linux server for the integration tests: real systemd, sshd and three small services.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd openssh-server sudo python3 \
    && rm -rf /var/lib/apt/lists/* && useradd -m -s /bin/bash -G systemd-journal ops && mkdir -p /home/ops/.ssh \
    && systemctl mask systemd-resolved.service getty.target console-getty.service
RUN printf '#!/bin/sh\necho "started token=fake-journal-secret"\nexec sleep infinity\n' > /usr/local/bin/demo && chmod +x /usr/local/bin/demo \
    && for n in web db; do printf '[Service]\nExecStart=/usr/local/bin/demo\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/demo-$n.service; done \
    && systemctl enable demo-web demo-db && systemctl mask demo-masked.service \
    && mkdir -p /home/ops/.config/systemd/user && cp /etc/systemd/system/demo-web.service /home/ops/.config/systemd/user/demo-user.service \
    && mkdir -p /var/lib/systemd/linger && touch /var/lib/systemd/linger/ops \
    && printf 'ops ALL=(ALL) ALL\nops ALL=(root) NOPASSWD: /usr/bin/systemctl restart demo-web.service\n' > /etc/sudoers.d/ops \
    && printf 'one\npassword=fake-file-secret\n' > /home/ops/app.log && ln -s /etc/passwd /home/ops/link.log
COPY authorized_keys /home/ops/.ssh/authorized_keys
COPY homelab-agent.* /home/ops/.homelab-mcp/
RUN chown -R ops:ops /home/ops && chmod 700 /home/ops/.ssh && chmod 600 /home/ops/.ssh/authorized_keys
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
