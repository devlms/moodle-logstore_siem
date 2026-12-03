<?php
// This file is part of Moodle - https://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <https://www.gnu.org/licenses/>.

/**
 * Strings for logstore_siem.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

$string['buffersize'] = 'Lines kept before writing';
$string['buffersize_desc'] = 'Lines are written in groups to save disk work. Every remaining line is written when the page finishes, so nothing waits longer than one request. Set to 0 to write each line at once.';
$string['cannotsyslog'] = 'Could not send to the system log.';
$string['cannotwrite'] = 'Could not write to {$a}.';
$string['destination'] = 'Write to';
$string['destination_desc'] = 'A file that a collector such as Filebeat, Fluent Bit or the Splunk forwarder reads, the system log (syslog), or both. Some syslog daemons cut long messages, so check yours accepts lines of a few kilobytes.';
$string['destinationboth'] = 'File and system log';
$string['destinationfile'] = 'File';
$string['destinationsyslog'] = 'System log';
$string['facility'] = 'Syslog facility';
$string['facility_desc'] = 'Used only when writing to the system log. Pick one your syslog daemon forwards to the SIEM.';
$string['intro'] = '<p>Writes security events (sign-ins, failed sign-ins, accounts, roles, permissions, site administrators, setting changes, web service tokens) as one JSON line each, for a SIEM to collect.</p><p>Lines go to <code>{$a->file}</code>. To use another file, set <code>$CFG->forced_plugin_settings[\'logstore_siem\'][\'filepath\']</code> in config.php. The path cannot be changed here on purpose: failed sign-ins write the username as typed.</p><p>Turn the store on in Manage log stores, then <a href="{$a->testurl}">send a test line</a>.</p>';
$string['notenabled'] = 'This store is not turned on, so only test lines are written. Turn it on in {$a}.';
$string['pluginname'] = 'Security log for SIEM';
$string['privacy:metadata:siem'] = 'Events are written as lines to a file or to the system log, where the site\'s SIEM collects them. Moodle cannot read them back, so it cannot export or delete them: the SIEM\'s retention rules apply.';
$string['privacy:metadata:siem:ip'] = 'The IP address the request came from.';
$string['privacy:metadata:siem:other'] = 'Extra details of the event, such as the username typed in a failed sign-in.';
$string['privacy:metadata:siem:realuserid'] = 'The real user, when someone is logged in as another user.';
$string['privacy:metadata:siem:relateduserid'] = 'The user the event is about, such as the person given a role.';
$string['privacy:metadata:siem:timecreated'] = 'When the event happened.';
$string['privacy:metadata:siem:userid'] = 'The user who did it.';
$string['privacy:metadata:siem:username'] = 'The username of each user named in the line.';
$string['scope'] = 'Events';
$string['scope_desc'] = 'Security events are always written. Add every change (anything created, updated or deleted), or every event, including each page view, which can be a lot of lines on a busy site.';
$string['scopeall'] = 'All events';
$string['scopechanges'] = 'Security events and every change';
$string['scopesecurity'] = 'Security events only';
$string['sendtest'] = 'Send a test line';
$string['testfailed'] = 'Test line not written: {$a->error}';
$string['testintro'] = 'Sends one line, named logstore_siem_test, to each destination below, so you can check that your SIEM receives it.';
$string['testmessage'] = 'Test line sent by {$a} from the Security log for SIEM settings.';
$string['testpage'] = 'Check the SIEM log';
$string['testsent'] = 'Test line written to {$a->where}.';
$string['testsentsyslog'] = 'Test line handed to {$a->where}. PHP cannot tell whether a syslog daemon received it: check that it arrives in your SIEM.';
