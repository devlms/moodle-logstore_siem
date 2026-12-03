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

namespace logstore_siem\local;

/**
 * Turns a Moodle log entry into one JSON line for a SIEM.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class record {
    /** @var string[] Events written whatever the scope: sign-ins, accounts, roles, permissions, settings, tokens. */
    public const SECURITY_EVENTS = [
        '\core\event\user_loggedin',
        '\core\event\user_loggedout',
        '\core\event\user_login_failed',
        '\core\event\user_loggedinas',
        '\core\event\user_created',
        '\core\event\user_updated',
        '\core\event\user_deleted',
        '\core\event\user_password_updated',
        '\core\event\user_password_policy_failed',
        '\core\event\role_assigned',
        '\core\event\role_unassigned',
        '\core\event\role_created',
        '\core\event\role_updated',
        '\core\event\role_deleted',
        '\core\event\role_capabilities_updated',
        '\core\event\role_allow_assign_updated',
        '\core\event\role_allow_override_updated',
        '\core\event\role_allow_switch_updated',
        '\core\event\role_allow_view_updated',
        '\core\event\capability_assigned',
        '\core\event\capability_unassigned',
        '\core\event\config_log_created',
        '\core\event\webservice_token_created',
        '\core\event\webservice_token_sent',
        '\core\event\webservice_login_failed',
        '\core\event\course_deleted',
        '\tool_mfa\event\user_failed_mfa',
        '\tool_mfa\event\user_passed_mfa',
        '\tool_mfa\event\user_setup_factor',
        '\tool_mfa\event\user_revoked_factor',
        '\tool_mfa\event\user_deleted_factor',
    ];

    /** @var string[] Events that record something being refused. */
    public const FAILURE_EVENTS = [
        '\core\event\user_login_failed',
        '\core\event\webservice_login_failed',
        '\core\event\user_password_policy_failed',
        '\tool_mfa\event\user_failed_mfa',
    ];

    /** @var string Setting names that hold secrets. */
    public const SECRET_SETTING = '/pass(word)?|secret|token|api_?key|private_?key|_key$|^key$/i';

    /** @var string[] Keys never written from an event's extra data. */
    public const DROPPED_OTHER = ['password', 'token', 'sesskey'];

    /** @var string What replaces a secret value. */
    public const REDACTED = '[redacted]';

    /** @var array User names already looked up in this request, by id. */
    protected static array $names = [];

    /**
     * Whether an event is always written.
     *
     * @param string $eventname
     * @return bool
     */
    public static function is_security_event(string $eventname): bool {
        return in_array($eventname, self::SECURITY_EVENTS, true);
    }

    /**
     * The line for a log entry, as the buffered writer keeps it ('other' JSON encoded, plus origin, ip, realuserid).
     *
     * @param array $entry
     * @return array
     */
    public static function from_entry(array $entry): array {
        global $CFG;
        $other = is_array($entry['other']) ? $entry['other'] : json_decode((string) $entry['other'], true);
        $other = is_array($other) ? $other : [];
        $name = $entry['eventname'];
        $details = self::details($name, $entry, $other);
        $other = self::clean_other($name, $other);

        $user = self::user((int) $entry['userid']);
        if (!empty($entry['realuserid'])) {
            $user['realuser'] = self::user((int) $entry['realuserid']);
        }

        return [
            '@timestamp' => gmdate('Y-m-d\TH:i:s\Z', (int) $entry['timecreated']),
            'site' => $CFG->wwwroot,
            'event' => [
                'name' => $name,
                'component' => $entry['component'],
                'action' => $entry['action'],
                'target' => $entry['target'],
                'crud' => $entry['crud'],
                'edulevel' => (int) $entry['edulevel'],
                'security' => self::is_security_event($name),
                'outcome' => in_array($name, self::FAILURE_EVENTS, true) ? 'failure' : 'success',
            ],
            'user' => $user,
            'related_user' => empty($entry['relateduserid']) ? null : self::user((int) $entry['relateduserid']),
            'source' => ['ip' => $entry['ip'] ?? null, 'origin' => $entry['origin'] ?? null],
            'context' => [
                'id' => (int) $entry['contextid'],
                'level' => (int) $entry['contextlevel'],
                'instanceid' => (int) $entry['contextinstanceid'],
            ],
            'course' => empty($entry['courseid']) ? null : ['id' => (int) $entry['courseid']],
            'object' => empty($entry['objecttable']) ? null : [
                'table' => $entry['objecttable'],
                'id' => $entry['objectid'] === null ? null : (int) $entry['objectid'],
            ],
            'other' => $other,
            'details' => $details,
            'message' => self::message($entry, $other),
        ];
    }

    /**
     * One line of text: JSON with no raw tags, quotes or ampersands, so typed text cannot become code or markup.
     *
     * @param array $line
     * @return string
     */
    public static function encode(array $line): string {
        return json_encode(
            $line,
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
                | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR
        );
    }

    /**
     * Facts the event's own data leaves out: role names, setting changes, which admins were added or removed.
     *
     * @param string $name
     * @param array $entry
     * @param array $other
     * @return array
     */
    protected static function details(string $name, array $entry, array $other): array {
        global $DB;
        if ($name === '\core\event\role_assigned' || $name === '\core\event\role_unassigned') {
            $role = $DB->get_field('role', 'shortname', ['id' => $entry['objectid']]);
            return ['role' => $role === false ? null : $role];
        }
        if ($name !== '\core\event\config_log_created') {
            return [];
        }
        $setting = (string) ($other['name'] ?? '');
        $secret = self::is_secret_setting($setting);
        $details = [
            'setting' => $setting,
            'plugin' => empty($other['plugin']) ? 'core' : $other['plugin'],
            'old_value' => $secret ? self::redact($other['oldvalue'] ?? null) : ($other['oldvalue'] ?? null),
            'value' => $secret ? self::redact($other['value'] ?? null) : ($other['value'] ?? null),
        ];
        if ($setting === 'siteadmins') {
            $old = self::ids($other['oldvalue'] ?? '');
            $new = self::ids($other['value'] ?? '');
            $details['admins_added'] = array_map([self::class, 'user'], array_values(array_diff($new, $old)));
            $details['admins_removed'] = array_map([self::class, 'user'], array_values(array_diff($old, $new)));
        }
        return $details;
    }

    /**
     * The event's extra data with secrets taken out.
     *
     * @param string $name
     * @param array $other
     * @return array
     */
    protected static function clean_other(string $name, array $other): array {
        foreach (self::DROPPED_OTHER as $key) {
            unset($other[$key]);
        }
        if ($name === '\core\event\config_log_created' && self::is_secret_setting((string) ($other['name'] ?? ''))) {
            foreach (['value', 'oldvalue'] as $key) {
                if (array_key_exists($key, $other)) {
                    $other[$key] = self::redact($other[$key]);
                }
            }
        }
        return $other;
    }

    /**
     * Whether a setting name looks like it holds a secret.
     *
     * @param string $setting
     * @return bool
     */
    public static function is_secret_setting(string $setting): bool {
        return (bool) preg_match(self::SECRET_SETTING, $setting);
    }

    /**
     * Replace a value with the redaction mark, keeping empty values as they are: "was empty" is not a secret.
     *
     * @param mixed $value
     * @return mixed
     */
    protected static function redact($value) {
        return ($value === null || $value === '') ? $value : self::REDACTED;
    }

    /**
     * User ids from a list such as "2, 5,9".
     *
     * @param mixed $list
     * @return int[]
     */
    protected static function ids($list): array {
        $ids = array_map('intval', preg_split('/[\s,]+/', (string) $list, -1, PREG_SPLIT_NO_EMPTY));
        return array_values(array_unique(array_filter($ids)));
    }

    /**
     * A user as id and username. Username is null when there is no such user (not logged in, or gone).
     *
     * @param int $id
     * @return array
     */
    public static function user(int $id): array {
        global $DB;
        if (!$id) {
            return ['id' => 0, 'name' => null];
        }
        if (!array_key_exists($id, self::$names)) {
            if (count(self::$names) > 1000) {
                self::$names = [];
            }
            $name = $DB->get_field('user', 'username', ['id' => $id]);
            self::$names[$id] = $name === false ? null : $name;
        }
        return ['id' => $id, 'name' => self::$names[$id]];
    }

    /**
     * Forget looked-up names (a user can be renamed between two requests in one test).
     */
    public static function reset_cache(): void {
        self::$names = [];
    }

    /**
     * The event's own description, in English, as the standard log shows it. Secrets are already taken out.
     *
     * @param array $entry
     * @param array $other
     * @return string|null
     */
    protected static function message(array $entry, array $other): ?string {
        $fields = ['eventname', 'component', 'action', 'target', 'objecttable', 'objectid', 'crud', 'edulevel',
            'contextid', 'contextlevel', 'contextinstanceid', 'userid', 'courseid', 'relateduserid', 'anonymous',
            'other', 'timecreated'];
        $data = [];
        foreach ($fields as $field) {
            $data[$field] = $entry[$field] ?? null;
        }
        $data['other'] = $other;
        try {
            $event = \core\event\base::restore($data, []);
            return $event ? (string) $event->get_description() : null;
        } catch (\Throwable $e) {
            return null;
        }
    }
}
