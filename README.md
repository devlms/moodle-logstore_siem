# Security log for SIEM (logstore_siem)

A Moodle log store that writes security events as one JSON line each, to a file or to the system log (syslog), so a SIEM can collect them.

Moodle already records these events in its own log table, but a SIEM cannot read that table without database access and custom queries. This store writes the events as plain JSON lines that any log collector can pick up. It was built for tracker issue [MDL-85305](https://moodle.atlassian.net/browse/MDL-85305), "Request for Improved Integration of Moodle Logs with SIEM Systems". The older Splunk and Graylog log stores stop at Moodle 3.1.

Supports Moodle 4.5 LTS to 5.3.

## What is written

Always: sign-ins, sign-outs, failed sign-ins, "log in as", accounts created, updated and deleted, password changes and password policy failures, roles given, taken away, created, changed and deleted, permission changes, every setting change Moodle logs, new web service tokens and web service sign-in failures, course deletions, and the multi-factor authentication events from tool_mfa.

Optionally, every change (anything created, updated or deleted), or every event including page views.

Each line has:

| Field | What it holds |
| --- | --- |
| `@timestamp` | When, in UTC, ISO 8601 |
| `site` | The site's address |
| `event` | `name`, `component`, `action`, `target`, `crud`, `edulevel`, `security` (true for the list above), `outcome` (`failure` for failed sign-ins, failed MFA and password policy failures) |
| `user` | `id` and `name` (username) of who did it, plus `realuser` when logged in as someone else |
| `related_user` | `id` and `name` of who it was done to |
| `source` | `ip` and `origin` (web, cli, ws, restore) |
| `context`, `course`, `object` | Where it happened and what it changed |
| `other` | The event's own extra data |
| `details` | Facts the event leaves out: the role's short name for role changes; setting name, plugin, old and new value for setting changes; for site administrator changes, `admins_added` and `admins_removed` with usernames |
| `message` | The event's description, as the standard log shows it |

Example (one line, wrapped here):

```json
{"@timestamp":"2026-12-03T09:14:02Z","site":"https://moodle.example.edu",
 "event":{"name":"\\core\\event\\config_log_created","component":"core","action":"created","target":"config_log",
 "crud":"c","edulevel":0,"security":true,"outcome":"success"},
 "user":{"id":2,"name":"admin"},"related_user":null,"source":{"ip":"203.0.113.7","origin":"web"},
 "context":{"id":1,"level":10,"instanceid":0},"course":null,"object":{"table":"config_log","id":812},
 "other":{"name":"siteadmins","oldvalue":"2","value":"2, 57","plugin":"core"},
 "details":{"setting":"siteadmins","plugin":"core","old_value":"2","value":"2, 57",
 "admins_added":[{"id":57,"name":"n.ferhat"}],"admins_removed":[]},
 "message":"The user with id '2' changed the config setting 'siteadmins' for component 'core' from '2' to '2, 57'."}
```

These are plain JSON lines with their own field names. They are not in Elastic Common Schema or any other SIEM's format, so map the fields in your collector.

## Secrets

- Password settings are already logged by Moodle as `********`. Settings whose names look like secrets (containing pass, secret or token, or ending in key, such as `smtppass`, `clientsecret` or `licensekey`) are written as `[redacted]` as well.
- `password`, `token` and `sesskey` are removed from any event's extra data.
- Failed sign-ins write the username as typed, which can be anything. Lines are JSON with `<`, `>` and `&` escaped, so typed text cannot start a new line or become markup or code.

## Set up

1. Install the plugin. It is **not** turned on by installing it.
2. Site administration > Plugins > Logging > Manage log stores: turn on "Security log for SIEM". Keep the standard log on as well: this store only writes, it cannot be used for reports.
3. Site administration > Plugins > Logging > Security log for SIEM: choose the events and where to write, then send a test line.

### File

By default lines go to `$CFG->dataroot/siem/moodle-siem.log`. To use another file, set it in config.php:

```php
$CFG->forced_plugin_settings['logstore_siem']['filepath'] = '/var/log/moodle/siem.log';
```

The web server user must be able to write to it. The path cannot be set in the browser on purpose: whoever chooses the path chooses where attacker-typed text is written.

Rotate the file with logrotate's `copytruncate`, since PHP opens it for each request:

```
/var/moodledata/siem/moodle-siem.log {
    daily
    rotate 14
    compress
    copytruncate
    missingok
}
```

### System log

Lines are sent with the ident `moodle` to the facility you choose (local0 by default). Failures are sent at warning level, everything else at info. Some syslog daemons cut messages over 1 KB or 8 KB; check yours (rsyslog: `$MaxMessageSize`). The syslog path has no automated test (CI has no syslog daemon to read back from): after setting it up, send a test line from the settings page and check that it arrives.

## When writing fails

A file or system log that cannot be written never breaks the page that caused the event. The failure goes to the web server's PHP error log and, with debugging on, to the page. The test page shows it too.

## Privacy

Lines leave Moodle. Moodle cannot read them back, so privacy requests cannot export or delete them. The privacy metadata says so; set retention in your SIEM.

## Tests

PHPUnit and Behat, on Moodle 4.5 and 5.3, PostgreSQL and MariaDB. The Behat tests sign in with a wrong password, enrol a student and add a site administrator through the real pages, then read the lines back from the file.

## Licence

GPL v3 or later. Made by [DevLMS](https://devlms.com).
