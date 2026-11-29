# Pag-deploy ng MediSentinel sa AWS (EC2, iisang server)

Ang setup: **isang EC2 instance (Ubuntu 24.04)** na may Node.js 22, MySQL 8 at Nginx.
Nginx ang tumatanggap sa port 80 (at 443 kapag may HTTPS) at ipinapasa sa app sa port 3000.

```
Browser ──► EC2 :80/:443 (Nginx) ──► Node.js :3000 (systemd: medisentinel) ──► MySQL 8 (localhost lang)
```

| File | Para saan |
|---|---|
| `ec2-setup.sh` | Isang beses: install lahat, gawa ng database, `.env`, service, backup |
| `update.sh` | Tuwing may bagong code: backup → pull → install → migrate → restart |
| `enable-https.sh` | Optional: libreng HTTPS gamit ang `sslip.io` o sarili mong domain |
| `backup-db.sh` | Daily backup ng database (kusang tumatakbo tuwing 02:30) |

---

## 0. Bago magsimula (sa PC mo)

1. **I-commit at i-push sa GitHub ang lahat ng changes**, kasama ang `deploy/` folder. Ang server ay kumukuha ng code mula sa GitHub.
   ```powershell
   git add -A
   git commit -m "Add AWS EC2 deployment scripts"
   git push origin main
   ```
2. Kung **private** ang repo, kailangan ng GitHub token sa pag-clone (tingnan ang step 4).
3. Sa AWS Console, piliin ang region na **Asia Pacific (Singapore) ap-southeast-1** (kanang itaas). Ito ang pinakamalapit sa Pilipinas.
4. (Inirerekomenda) **Billing → Budgets → Create budget → Zero spend budget** para ma-email ka kapag may singil na.

## 1. Gumawa ng EC2 instance

EC2 → **Launch instance**:

| Setting | Ilagay |
|---|---|
| Name | `medisentinel` |
| AMI | **Ubuntu Server 24.04 LTS** (64-bit x86) |
| Instance type | **t3.micro** (o t2.micro), yung may label na *Free tier eligible* |
| Key pair | **Create new key pair** → RSA, `.pem` → i-save ang file (hal. `C:\Users\<ikaw>\.ssh\medisentinel.pem`) |
| Network settings → Edit | Security group: **Allow SSH from My IP**, **Allow HTTP from the internet**, **Allow HTTPS from the internet** |
| Storage | **20–30 GiB gp3** (hanggang 30 GB ang libre sa free tier) |

I-click ang **Launch instance**.

## 2. Elastic IP (para hindi magbago ang IP)

EC2 → **Elastic IPs → Allocate Elastic IP address → Allocate**, tapos **Actions → Associate Elastic IP address** → piliin ang `medisentinel` instance.
Ito na ang permanenteng IP mo (hal. `13.250.10.20`).

## 3. Kumonekta sa server

Pinakamadali: EC2 → piliin ang instance → **Connect → EC2 Instance Connect → Connect** (bubukas sa browser ang terminal).

O sa PowerShell:
```powershell
ssh -i C:\Users\<ikaw>\.ssh\medisentinel.pem ubuntu@<ELASTIC-IP>
```

## 4. I-install ang MediSentinel (sa server)

```bash
git clone https://github.com/Marcgabia/MediSentinel.git ~/MediSentinel
sudo bash ~/MediSentinel/deploy/ec2-setup.sh
```

Kung private ang repo, gumawa ng GitHub **fine-grained personal access token** (Contents: Read-only, para sa repo na ito lang) at gamitin ito:
```bash
git clone https://<TOKEN>@github.com/Marcgabia/MediSentinel.git ~/MediSentinel
```

Tatagal ito ng mga 5–10 minuto. Sa dulo, ipapakita nito ang URL at ang **admin password**. Naka-save din ito sa `/root/medisentinel-admin.txt` (`sudo cat /root/medisentinel-admin.txt`).

## 5. Buksan ang site

Pumunta sa `http://<ELASTIC-IP>`, mag-login bilang `admin` gamit ang password mula sa step 4, tapos palitan agad ang password sa **Settings → My password**.

Optional na sample data o systems (sa server):
```bash
cd /opt/medisentinel
sudo -u medisentinel npm run systems:register
sudo -u medisentinel npm run seed:demo
```

## 6. (Optional pero inirerekomenda) HTTPS kahit walang domain

```bash
sudo bash /opt/medisentinel/deploy/enable-https.sh
```
Gagawa ito ng address na `https://13-250-10-20.sslip.io` (ang IP mo, may gitling) na may libreng Let's Encrypt certificate. Kapag may sarili ka nang domain, ituro ang **A record** nito sa Elastic IP, tapos:
```bash
sudo bash /opt/medisentinel/deploy/enable-https.sh audit.example.com you@example.com
```

> Hangga't HTTP lang, hindi naka-encrypt ang passwords at session. Huwag gumamit ng totoong data hangga't walang HTTPS.

---

## Pang-araw-araw

| Gawain | Command (sa server) |
|---|---|
| Mag-deploy ng bagong code (pagka-`git push` mo) | `sudo bash /opt/medisentinel/deploy/update.sh` |
| Tingnan ang logs | `sudo journalctl -u medisentinel -f` |
| Status / restart | `sudo systemctl status medisentinel` · `sudo systemctl restart medisentinel` |
| Manual na backup | `sudo medisentinel-backup` (nasa `/var/backups/medisentinel/`) |
| I-edit ang settings | `sudo nano /opt/medisentinel/.env` tapos `sudo systemctl restart medisentinel` |

### I-download ang backup at ang `.env` sa PC mo

**Napakahalaga ng `AUDIT_SIGNING_KEY` sa `.env`.** Kapag nawala ito, hindi na mabe-verify ang lahat ng lumang audit records. Kopyahin ito sa ligtas na lugar sa PC mo:

```powershell
# Sa PowerShell sa PC mo
ssh -i C:\Users\<ikaw>\.ssh\medisentinel.pem ubuntu@<ELASTIC-IP> "sudo cat /opt/medisentinel/.env" > medisentinel-prod.env
scp -i C:\Users\<ikaw>\.ssh\medisentinel.pem "ubuntu@<ELASTIC-IP>:/var/backups/medisentinel/*.sql.gz" .
```
(Kung `Permission denied` ang `scp`, patakbuhin muna sa server: `sudo chmod 644 /var/backups/medisentinel/*.sql.gz`.)
Huwag i-commit ang `medisentinel-prod.env` sa git.

Para may backup din sa AWS: EC2 → **Elastic Block Store → Snapshots** (o **Data Lifecycle Manager** para sa daily snapshots ng volume).

## Kapag may problema

| Sintomas | Gawin |
|---|---|
| Hindi bumubukas ang site | Tingnan kung may inbound rule para sa **HTTP 80** ang security group; `sudo systemctl status nginx medisentinel` |
| `502 Bad Gateway` | Hindi tumatakbo ang app: `sudo journalctl -u medisentinel -n 100 --no-pager` |
| Bumabalik sa login pagka-login | Kung HTTP pa lang, dapat `COOKIE_SECURE=false` sa `.env`. Kapag HTTPS na, `true` |
| `SUPER privilege` / trigger error sa migrate | Siguraduhing nandoon ang `/etc/mysql/mysql.conf.d/zz-medisentinel.cnf`, tapos `sudo systemctl restart mysql` |
| Na-kill ang process dahil kulang ang memory | May 2 GB swap na mula sa setup script; kung kulang pa, mag-upgrade sa `t3.small` |

## Gastos

- **Free tier (unang 12 buwan, o credits sa mas bagong accounts):** sakop ang t3.micro 750 oras/buwan, 30 GB storage at isang public IPv4.
- **Pagkatapos ng free tier:** mga **US$10–13/buwan** (t3.micro + 20 GB gp3 + public IPv4).
- Kapag hindi na ginagamit: **Terminate** ang instance at **Release** ang Elastic IP. Naniningil ang Elastic IP na hindi naka-attach sa tumatakbong instance.
