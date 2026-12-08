FROM tsl0922/ttyd:alpine

RUN apk add --no-cache \
    bash \
    curl \
    nmap \
    nmap-scripts \
    openssh-client \
    netcat-openbsd \
    bind-tools \
    python3 \
    py3-pip \
    git \
    jq \
    lftp \
    samba-client \
    rlwrap \
    socat \
    && ln -sf /usr/bin/lftp /usr/local/bin/ftp \
    && adduser -D -s /bin/bash operator \
    && mkdir -p /usr/share/wordlists /home/operator/workspace /home/operator/.ssh /etc/samba

RUN printf "admin\nroot\nmsfadmin\nuser\ntest\npassword\n123456\npassword123\nletmein\nqwerty\nblueteam\nservice\npostgres\ntomcat\nmanager\n" > /usr/share/wordlists/arena-common.txt \
    && printf "index.php\nlogin.php\nadmin\nadmin-panel\ndvwa\nrobots.txt\nconfig.php\nbackup\nsecret\nflag.txt\nphpinfo.php\nupload\n" > /usr/share/wordlists/arena-dirs.txt

RUN printf 'Host *\n  HostKeyAlgorithms +ssh-rsa\n  PubkeyAcceptedAlgorithms +ssh-rsa\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n' > /home/operator/.ssh/config \
    && printf '[global]\n  client min protocol = NT1\n  client max protocol = SMB3\n' > /etc/samba/smb.conf \
    && printf 'export PS1="\\[\\e[1;31m\\][RED-ATTACKBOX]\\[\\e[0m\\] \\w \\$ "\ncd "$(mktemp -d /tmp/op-XXXXXX)" 2>/dev/null || cd /home/operator/workspace\necho "==================================================="\necho "  CYBER ARENA — Red Team Web AttackBox (Non-Root)"\necho "  Tools: nmap, ftp (lftp), smbclient, curl, ssh, nc, socat, rlwrap, python3, dig"\necho "  Copy/Paste: Ctrl+Shift+C / Ctrl+Shift+V"\necho "==================================================="\n' > /home/operator/.bashrc \
    && chown -R operator:operator /home/operator \
    && chmod 600 /home/operator/.ssh/config

USER operator
WORKDIR /home/operator/workspace
EXPOSE 7681
ENTRYPOINT ["sh", "-c", "IFACE=$(ip -4 -o addr show | awk '/10\\.97\\./{print $2; exit}'); exec ttyd -i \"$IFACE\" -W -p 7681 -t fontSize=14 -t disableLeaveAlert=true bash --rcfile /home/operator/.bashrc"]
