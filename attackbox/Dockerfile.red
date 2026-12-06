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
    && mkdir -p /usr/share/wordlists /root/workspace

RUN printf "admin\nroot\nmsfadmin\nuser\ntest\npassword\n123456\npassword123\nletmein\nqwerty\nblueteam\nservice\npostgres\ntomcat\nmanager\n" > /usr/share/wordlists/arena-common.txt \
    && printf "index.php\nlogin.php\nadmin\nadmin-panel\ndvwa\nrobots.txt\nconfig.php\nbackup\nsecret\nflag.txt\nphpinfo.php\nupload\n" > /usr/share/wordlists/arena-dirs.txt

RUN mkdir -p /root/.ssh && printf 'Host *\n  HostKeyAlgorithms +ssh-rsa\n  PubkeyAcceptedAlgorithms +ssh-rsa\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n' > /root/.ssh/config && chmod 600 /root/.ssh/config \
    && mkdir -p /etc/samba && printf '[global]\n  client min protocol = NT1\n  client max protocol = SMB3\n' > /etc/samba/smb.conf

RUN printf 'export PS1="\\[\\e[1;31m\\][RED-ATTACKBOX]\\[\\e[0m\\] \\w \\$ "\necho "==================================================="\necho "  CYBER ARENA — Red Team Web AttackBox (Isolated)"\necho "  Tools: nmap, ftp (lftp), smbclient, curl, ssh, nc, socat, rlwrap, python3, dig"\necho "  Targets: 10.99.1.11 (S1) | 10.99.1.21 (S2) | 10.99.1.31 (S3)"\necho "  Copy/Paste: Ctrl+Shift+C / Ctrl+Shift+V"\necho "==================================================="\n' > /root/.bashrc

WORKDIR /root/workspace
EXPOSE 7681
ENTRYPOINT ["ttyd", "-W", "-p", "7681", "-t", "fontSize=14", "-t", "disableLeaveAlert=true", "bash", "--rcfile", "/root/.bashrc"]
