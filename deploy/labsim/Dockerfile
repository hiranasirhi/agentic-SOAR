# PROTEGO lab-sim Linux victim (compose profile "labsim").
#
# A real Linux host for the response primitives when the VirtualBox lab VMs are
# not available: sshd, UFW on iptables, sudo, a local account to disable, and
# processes to kill. The Response/Containment agents act on it over SSH exactly
# as on linux-victim, and the Verification service checks the result the same
# way (kernel rule, ufw status, passwd -S, ps). It runs only on the compose
# network: nothing outside this Docker host can reach it.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server ufw iptables sudo procps iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash soar \
 && useradd -m -s /bin/bash alice && echo 'alice:lab-only-not-a-secret' | chpasswd \
 && printf '%s\n' \
    'soar ALL=(root) NOPASSWD: /usr/sbin/ufw, /usr/sbin/iptables, /usr/sbin/ip6tables, /usr/bin/passwd, /usr/sbin/usermod, /usr/bin/pkill, /usr/bin/kill, /usr/bin/chage' \
    > /etc/sudoers.d/soar && chmod 440 /etc/sudoers.d/soar \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config \
 && sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw \
 && : > /etc/ufw/sysctl.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
