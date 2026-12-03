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
 * Where lines go: an append-only file, the system log (syslog), or both.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class destination {
    /** @var string[] Syslog facilities offered in the settings. */
    public const FACILITIES = ['local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7', 'user', 'auth'];

    /**
     * The file lines are appended to. Only config.php (or the command line) can change it, never a web form:
     * failed logins write text chosen by whoever typed the username, so the path must not be chosen in a browser.
     *
     * @return string
     */
    public static function file_path(): string {
        global $CFG;
        $path = get_config('logstore_siem', 'filepath');
        return empty($path) ? $CFG->dataroot . '/siem/moodle-siem.log' : $path;
    }

    /**
     * The destinations chosen in the settings.
     *
     * @return string[] Some of 'file', 'syslog'.
     */
    public static function chosen(): array {
        $choice = get_config('logstore_siem', 'destination');
        if ($choice === 'both') {
            return ['file', 'syslog'];
        }
        return [$choice === 'syslog' ? 'syslog' : 'file'];
    }

    /**
     * Write lines to every chosen destination. Never throws: a log that cannot be written must not break the page.
     *
     * @param array[] $lines
     * @return array Per destination: ['ok' => bool, 'error' => ?string, 'where' => string].
     */
    public static function write(array $lines): array {
        $results = [];
        if (!$lines) {
            return $results;
        }
        foreach (self::chosen() as $destination) {
            $where = $destination === 'file' ? self::file_path() : 'syslog ' . self::facility_name();
            try {
                $destination === 'file' ? self::append($lines) : self::syslog($lines);
                $results[$destination] = ['ok' => true, 'error' => null, 'where' => $where];
            } catch (\Throwable $e) {
                $results[$destination] = ['ok' => false, 'error' => $e->getMessage(), 'where' => $where];
            }
        }
        return $results;
    }

    /**
     * Append lines to the file under an exclusive lock, so two requests never mix their lines.
     *
     * @param array[] $lines
     */
    protected static function append(array $lines): void {
        global $CFG;
        $path = self::file_path();
        $dir = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, $CFG->directorypermissions ?? 02777, true) && !is_dir($dir)) {
            throw new \moodle_exception('cannotwrite', 'logstore_siem', '', $path);
        }
        $text = '';
        foreach ($lines as $line) {
            $text .= record::encode($line) . "\n";
        }
        $new = !file_exists($path);
        $handle = @fopen($path, 'ab');
        if (!$handle) {
            throw new \moodle_exception('cannotwrite', 'logstore_siem', '', $path);
        }
        try {
            if (!flock($handle, LOCK_EX) || fwrite($handle, $text) !== strlen($text)) {
                throw new \moodle_exception('cannotwrite', 'logstore_siem', '', $path);
            }
            fflush($handle);
            flock($handle, LOCK_UN);
        } finally {
            fclose($handle);
        }
        if ($new) {
            @chmod($path, $CFG->filepermissions ?? 0666);
        }
    }

    /**
     * Send lines to the system log, failures at warning level, the rest at info.
     *
     * @param array[] $lines
     */
    protected static function syslog(array $lines): void {
        if (!function_exists('openlog') || !openlog('moodle', LOG_ODELAY | LOG_PID, self::facility())) {
            throw new \moodle_exception('cannotsyslog', 'logstore_siem');
        }
        try {
            foreach ($lines as $line) {
                $priority = ($line['event']['outcome'] ?? '') === 'failure' ? LOG_WARNING : LOG_INFO;
                if (!syslog($priority, record::encode($line))) {
                    throw new \moodle_exception('cannotsyslog', 'logstore_siem');
                }
            }
        } finally {
            closelog();
        }
    }

    /**
     * The facility name chosen in the settings.
     *
     * @return string
     */
    public static function facility_name(): string {
        $name = get_config('logstore_siem', 'facility');
        return in_array($name, self::FACILITIES, true) ? $name : 'local0';
    }

    /**
     * The facility constant. The local ones do not exist on Windows, where only user is available.
     *
     * @return int
     */
    protected static function facility(): int {
        $constant = 'LOG_' . strtoupper(self::facility_name());
        return defined($constant) ? constant($constant) : LOG_USER;
    }

    /**
     * Write one test line, as the current user, to every chosen destination.
     *
     * @return array As write() returns.
     */
    public static function send_test(): array {
        global $USER, $CFG;
        $user = record::user((int) $USER->id);
        $line = [
            '@timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'site' => $CFG->wwwroot,
            'event' => [
                'name' => 'logstore_siem_test',
                'component' => 'logstore_siem',
                'action' => 'sent',
                'target' => 'test',
                'crud' => 'r',
                'edulevel' => 0,
                'security' => false,
                'outcome' => 'success',
            ],
            'user' => $user,
            'related_user' => null,
            'source' => ['ip' => getremoteaddr(null), 'origin' => 'web'],
            'context' => ['id' => \context_system::instance()->id, 'level' => CONTEXT_SYSTEM, 'instanceid' => 0],
            'course' => null,
            'object' => null,
            'other' => [],
            'details' => [],
            'message' => get_string('testmessage', 'logstore_siem', $user['name']),
        ];
        return self::write([$line]);
    }
}
