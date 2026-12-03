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

namespace logstore_siem\log;

use logstore_siem\local\destination;
use logstore_siem\local\record;

/**
 * A write-only log store: security events as JSON lines, for a SIEM to collect.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class store implements \tool_log\log\writer {
    use \tool_log\helper\store;
    use \tool_log\helper\buffered_writer;

    /** @var string Which events to write besides security ones: security, changes or all. */
    protected string $scope;

    /**
     * Set up the store.
     *
     * @param \tool_log\log\manager $manager
     */
    public function __construct(\tool_log\log\manager $manager) {
        $this->helper_setup($manager);
        $this->buffersize = (int) $this->get_config('buffersize', 50);
        $this->jsonformat = true;
        $this->scope = (string) $this->get_config('scope', 'security');
    }

    /**
     * Security events are always written; other events only as far as the scope goes.
     *
     * @param \core\event\base $event
     * @return bool
     */
    protected function is_event_ignored(\core\event\base $event) {
        if (record::is_security_event($event->eventname)) {
            return false;
        }
        if ($this->scope === 'all') {
            return false;
        }
        if ($this->scope === 'changes') {
            return $event->crud === 'r';
        }
        return true;
    }

    /**
     * Write the buffered entries. A failure is reported for developers and in the PHP error log, never thrown.
     *
     * @param array $evententries
     */
    protected function insert_event_entries($evententries) {
        try {
            $lines = array_map([record::class, 'from_entry'], $evententries);
            $results = destination::write($lines);
        } catch (\Throwable $e) {
            $results = ['record' => ['ok' => false, 'error' => $e->getMessage(), 'where' => '']];
        }
        foreach ($results as $name => $result) {
            if (!$result['ok']) {
                $message = "logstore_siem: could not write to {$name} {$result['where']}: {$result['error']}";
                debugging($message, DEBUG_NORMAL);
                if (!(defined('PHPUNIT_TEST') && PHPUNIT_TEST)) {
                    // A security log that silently stops is worse than a noisy one: admins without debugging on
                    // still need to find this in the web server's error log.
                    // phpcs:ignore moodle.PHP.ForbiddenFunctions.FoundWithAlternative
                    error_log($message);
                }
            }
        }
    }
}
