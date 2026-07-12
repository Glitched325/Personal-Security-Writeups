# Cap - HTB Writeup

---

## Goal

Deduce the vulnerability, exploit it to gain access, then escalate privilege

---

## Steps

---

first i run an nmap scan, and notice 3 ports: http, ftp, and ssh. After that, i check on the http site and see im logged
as "Nathan". Then i browse around, realizing "Security Snapshot" allows me to download capture files, trying the first
gives nothing, so i try multiple different numbers in the url ("https://IP/data/#"), until eventually i tried 0, and
finally found the user and pass. Using those credentials, i was able to open the user on both ftp and ssh, and on there
i found a file named "user.txt" which contained the first flag. after that, i wanted to figure out how to escalate
to admin/root, so i ran command "getcap -r / 2>/dev/null" to see what all i had permissions to run, and in doing so 
i saw 4 things:

```
/usr/bin/python3.8 = cap_setuid,cap_net_bind_service+eip
/usr/bin/ping = cap_net_raw+ep
/usr/bin/traceroute6.iputils = cap_net_raw+ep
/usr/bin/mtr-packet = cap_net_raw+ep
```

the last 3 arent much, but python is, as it has "setuid" permissions, which lets non root run python as root essentially.
Knowing that i did some research, and i found the website GTFOBins.org, and on there i found "python", and found this
one liner to execute an interactive system shell:

```
python -c 'import os; os.setuid(0); os.execl("/bin/sh", "sh")'
```

using that, i managed to get root access, and got the final flag within root.txt.
