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
 * Steps that read the SIEM log file the test site writes.
 *
 * @package    logstore_siem
 * @category   test
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

use Behat\Gherkin\Node\TableNode;
use Behat\Mink\Exception\ExpectationException;

// NOTE: no MOODLE_INTERNAL test here, this file may be required by behat before including /config.php.

require_once(__DIR__ . '/../../../../../../../lib/behat/behat_base.php');

/**
 * Steps that read the SIEM log file the test site writes.
 *
 * The behat process and the test site share the same data root, so the file is read directly.
 */
class behat_logstore_siem extends behat_base {
    /**
     * Start from an empty log file.
     *
     * @Given /^the SIEM log is empty$/
     */
    public function the_siem_log_is_empty(): void {
        @unlink(\logstore_siem\local\destination::file_path());
    }

    /**
     * Check that the log has a line for an event whose fields have the given values.
     *
     * Fields are dot paths into the line, such as user.name or details.role. A value of [none] means null.
     *
     * @Then /^the SIEM log has a "(?P<event_string>[^"]*)" line with:$/
     * @param string $event Event name, or its last part, such as role_assigned.
     * @param TableNode $fields
     */
    public function the_siem_log_has_a_line_with(string $event, TableNode $fields): void {
        $wanted = $fields->getRowsHash();
        $seen = [];
        foreach ($this->lines() as $line) {
            $name = $line['event']['name'] ?? '';
            if ($name !== $event && !str_ends_with($name, '\\' . $event)) {
                continue;
            }
            $actual = [];
            foreach (array_keys($wanted) as $path) {
                $value = $line;
                foreach (explode('.', $path) as $key) {
                    $value = is_array($value) && array_key_exists($key, $value) ? $value[$key] : null;
                }
                $actual[$path] = match (true) {
                    $value === null => '[none]',
                    is_string($value) => $value,
                    is_scalar($value) => var_export($value, true),
                    default => json_encode($value),
                };
            }
            if ($actual == $wanted) {
                return;
            }
            $seen[] = json_encode($actual);
        }
        throw new ExpectationException(
            "No $event line with " . json_encode($wanted) . '. Lines for that event: ' . (implode('; ', $seen) ?: 'none'),
            $this->getSession()
        );
    }

    /**
     * Every line in the log file, decoded.
     *
     * @return array[]
     */
    protected function lines(): array {
        $path = \logstore_siem\local\destination::file_path();
        $lines = [];
        foreach (file_exists($path) ? file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [] as $text) {
            $lines[] = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
        }
        return $lines;
    }
}
