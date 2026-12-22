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

namespace logstore_siem;

#[\PHPUnit\Framework\Attributes\CoversNothing]
/**
 * Installing the store must not turn it on: an admin decides where security logs go.
 *
 * @package    logstore_siem
 * @category   test
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @coversNothing
 */
final class install_test extends \advanced_testcase {
    /**
     * After install the store is available but not among the enabled stores, and its defaults are set.
     */
    public function test_installed_but_off(): void {
        $this->assertArrayHasKey('logstore_siem', get_log_manager()->get_store_plugins());
        $this->assertStringNotContainsString('logstore_siem', (string) get_config('tool_log', 'enabled_stores'));
        $this->assertSame('security', get_config('logstore_siem', 'scope'));
        $this->assertSame('file', get_config('logstore_siem', 'destination'));
    }
}
