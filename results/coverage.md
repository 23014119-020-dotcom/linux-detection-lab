# Detection coverage

**9 of 11 techniques were detected.**

| ATT&CK | Technique | What the attacker did | Detected | What the hunter said |
| --- | --- | --- | --- | --- |
| T1136.001 | Create Local Account | Add a hidden second root account | yes | new account labghost with full root rights (user id 0) |
| T1098.004 | SSH Authorized Keys | Add an SSH key to come back without a password | yes | new file /root/.ssh/authorized_keys |
| T1053.003 | Cron | Run a program every night | yes | new file /etc/cron.d/lab-update |
| T1543.002 | Systemd Service | Install a fake update service | yes | new file /etc/systemd/system/lab-update.service |
| T1548.001 | Setuid and Setgid | Hide a program that runs as root | yes | new setuid program /tmp/.lab-true |
| T1548.003 | Sudo and Sudo Caching | Allow sudo without a password | yes | new file /etc/sudoers.d/lab |
| T1546.004 | Unix Shell Configuration Modification | Start a program at every login | yes | changed file /root/.bashrc |
| T1070.006 | Timestomp | Add a file and give it a two year old date | yes | /etc/profile.d/lab.sh is new content with an old date |
| T1685.006 | Clear Linux or Mac System Logs | Empty the login log | yes | log /var/log/auth.log got smaller |
| T1003.008 | /etc/passwd and /etc/shadow | Read the password hashes | **NO** | - |
| T1087.001 | Local Account Discovery | List the accounts | **NO** | - |

## Missed, and what would be needed

- **T1003.008 /etc/passwd and /etc/shadow**: Reading leaves no change on the disk. It needs live monitoring, for example a Linux audit rule on this file.
- **T1087.001 Local Account Discovery**: Reading leaves no change on the disk. It needs live monitoring, for example a Linux audit rule on this file. Normal programs also read it all day, so an alert here would be noisy.
