# Technical Analysis: Web Server Compromise at a University Department

*Fictional analysis. All hosts, accounts, and indicators are invented.*

## Initial Access

The actor exploited an internet-facing content management platform running an
outdated plugin, achieving unauthenticated remote code execution as the web
service user.

## Foothold

Immediately after exploitation the actor wrote a web shell to the application's
upload directory. The web shell accepted commands as a base64-encoded payload in a
POST parameter and decoded them at runtime before passing them to a shell script.

## Discovery

The actor ran a series of enumeration commands. They collected hostname and OS
details, enumerated running processes with `ps -ef`, and enumerated network
adapters. They also recursively listed files under the departmental file share
mount, apparently searching for grant documentation.

## Credential Access

The actor searched for files containing passwords across the web root and the home
directory of the service account, recovering a database connection string with
hardcoded credentials in a script.

## Lateral Movement

Using the recovered database credentials the actor moved laterally over SSH to the
database host. On that host they created a local account named `pgbackup` and added
it to a sudoers group.

## Persistence and Exfiltration

Persistence was established with a cron entry that re-established the shell every
fifteen minutes. Collected material was compressed with a password-protected
7-Zip archive and exfiltrated over FTP to a host in a commercial hosting range.

## Anti-Forensics

Before losing access the actor deleted the dropped file from the upload directory
and truncated the web server access log for the period of the intrusion.
