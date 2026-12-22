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

#[\PHPUnit\Framework\Attributes\CoversClass(\logstore_siem\log\store::class)]
#[\PHPUnit\Framework\Attributes\CoversClass(\logstore_siem\local\record::class)]
#[\PHPUnit\Framework\Attributes\CoversClass(\logstore_siem\local\destination::class)]
/**
 * Tests for the SIEM log store: what is written, and how.
 *
 * @package    logstore_siem
 * @category   test
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \logstore_siem\log\store
 * @covers     \logstore_siem\local\record
 * @covers     \logstore_siem\local\destination
 */
final class store_test extends \advanced_testcase {
    /** @var string The log file for this test. */
    private string $file;

    /**
     * Turn the store on, with no buffering, writing to a file in the test data root.
     */
    protected function setUp(): void {
        global $CFG;
        parent::setUp();
        $this->resetAfterTest();
        // Log stores only get events once the transaction is committed.
        $this->preventResetByRollback();
        // User ids are reused from test to test, so names looked up earlier would be wrong.
        \logstore_siem\local\record::reset_cache();
        $this->file = $CFG->dataroot . '/siem/moodle-siem.log';
        @unlink($this->file);
        set_config('enabled_stores', 'logstore_siem', 'tool_log');
        set_config('buffersize', 0, 'logstore_siem');
        get_log_manager(true);
    }

    /**
     * Stop the store, so no later test writes through it.
     */
    protected function tearDown(): void {
        get_log_manager()->dispose();
        set_config('enabled_stores', '', 'tool_log');
        get_log_manager(true);
        parent::tearDown();
    }

    /**
     * The lines written so far, decoded.
     *
     * @return array[]
     */
    private function lines(): array {
        if (!file_exists($this->file)) {
            return [];
        }
        $lines = array_filter(explode("\n", file_get_contents($this->file)), 'strlen');
        return array_values(array_map(fn($line) => json_decode($line, true, 512, JSON_THROW_ON_ERROR), $lines));
    }

    /**
     * Lines for one event name.
     *
     * @param string $eventname
     * @return array[]
     */
    private function lines_for(string $eventname): array {
        return array_values(array_filter($this->lines(), fn($l) => $l['event']['name'] === $eventname));
    }

    /**
     * A role assignment is one JSON line with who did it, to whom, where, and the role's short name.
     */
    public function test_role_assignment_line(): void {
        global $CFG;
        $admin = get_admin();
        $this->setAdminUser();
        $student = $this->getDataGenerator()->create_user(['username' => 'amira.haddad']);
        $course = $this->getDataGenerator()->create_course();
        $context = \context_course::instance($course->id);
        $roleid = $this->getDataGenerator()->create_role(['shortname' => 'auditor']);

        role_assign($roleid, $student->id, $context->id);

        $lines = $this->lines_for('\core\event\role_assigned');
        $this->assertCount(1, $lines);
        $line = $lines[0];
        $this->assertTrue($line['event']['security']);
        $this->assertSame('success', $line['event']['outcome']);
        $this->assertSame('core', $line['event']['component']);
        $this->assertSame('assigned', $line['event']['action']);
        $this->assertSame('c', $line['event']['crud']);
        $this->assertSame((int) $admin->id, $line['user']['id']);
        $this->assertSame('admin', $line['user']['name']);
        $this->assertSame((int) $student->id, $line['related_user']['id']);
        $this->assertSame('amira.haddad', $line['related_user']['name']);
        $this->assertSame('auditor', $line['details']['role']);
        $this->assertSame((int) $course->id, $line['course']['id']);
        $this->assertSame($context->id, $line['context']['id']);
        $this->assertSame($CFG->wwwroot, $line['site']);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $line['@timestamp']);
        $this->assertStringContainsString("'$student->id'", $line['message']);
        $this->assertArrayNotHasKey('realuser', $line['user']);
    }

    /**
     * Course views are not security events: left out by default, written when the scope is everything.
     */
    public function test_scope(): void {
        $course = $this->getDataGenerator()->create_course();
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        $view = fn() => \core\event\course_viewed::create(['context' => \context_course::instance($course->id)])->trigger();
        $update = fn() => \core\event\course_updated::create([
            'objectid' => $course->id,
            'context' => \context_course::instance($course->id),
            'other' => ['shortname' => $course->shortname, 'fullname' => $course->fullname],
        ])->trigger();

        $courselines = fn() => array_values(array_filter(
            array_column(array_column($this->lines(), 'event'), 'name'),
            fn($name) => str_starts_with($name, '\\core\\event\\course_')
        ));

        $view();
        $update();
        $this->assertSame([], $courselines(), 'Default scope: security events only');

        set_config('scope', 'changes', 'logstore_siem');
        get_log_manager(true);
        $view();
        $update();
        $this->assertSame(['\core\event\course_updated'], $courselines());

        set_config('scope', 'all', 'logstore_siem');
        get_log_manager(true);
        $view();
        $this->assertSame(['\core\event\course_updated', '\core\event\course_viewed'], $courselines());
        $last = $this->lines()[count($this->lines()) - 1];
        $this->assertFalse($last['event']['security']);
    }

    /**
     * A failed login is written even though nothing changed, marked as a failure. The typed username is attacker
     * text: it stays one line, and no raw PHP or HTML tag reaches the file.
     */
    public function test_failed_login_is_safe_to_write(): void {
        $typed = "<?php system(\$_GET['c']); ?>\n{\"event\":\"forged\"}";
        \core\event\user_login_failed::create(['userid' => 0, 'other' => ['username' => $typed, 'reason' => 1]])->trigger();

        $raw = file_get_contents($this->file);
        $this->assertSame(1, substr_count($raw, "\n"));
        $this->assertStringNotContainsString('<?php', $raw);
        $this->assertStringNotContainsString('<', $raw);
        $line = $this->lines()[0];
        $this->assertSame('failure', $line['event']['outcome']);
        $this->assertTrue($line['event']['security']);
        $this->assertSame($typed, $line['other']['username']);
    }

    /**
     * Adding and removing site administrators names who was added and who was removed, not just two id lists.
     * Core writes the lists with ", " between ids.
     */
    public function test_site_admin_changes_are_named(): void {
        $this->setAdminUser();
        $admin = get_admin();
        $nadia = $this->getDataGenerator()->create_user(['username' => 'nadia.ferhat']);
        $omar = $this->getDataGenerator()->create_user(['username' => 'omar.belkacem']);

        add_to_config_log('siteadmins', "{$admin->id}, {$omar->id}", "{$admin->id}, {$nadia->id}", 'core');
        // Making someone the main administrator only reorders the list; core logs it with no plugin.
        add_to_config_log('siteadmins', "{$admin->id}, {$nadia->id}", "{$nadia->id}, {$admin->id}", null);

        $lines = $this->lines_for('\core\event\config_log_created');
        $this->assertCount(2, $lines);
        $this->assertSame('siteadmins', $lines[0]['details']['setting']);
        $this->assertSame([['id' => (int) $nadia->id, 'name' => 'nadia.ferhat']], $lines[0]['details']['admins_added']);
        $this->assertSame([['id' => (int) $omar->id, 'name' => 'omar.belkacem']], $lines[0]['details']['admins_removed']);
        $this->assertSame([], $lines[1]['details']['admins_added']);
        $this->assertSame([], $lines[1]['details']['admins_removed']);
        $this->assertSame('core', $lines[1]['details']['plugin']);
    }

    /**
     * Settings whose names look like secrets have their values replaced; others keep theirs.
     * Core already masks password fields as ********, but plain text settings holding keys are logged in clear.
     */
    public function test_secret_settings_are_redacted(): void {
        $this->setAdminUser();
        add_to_config_log('apikey', 'sk-old-1234', 'sk-new-5678', 'local_example');
        add_to_config_log('clientsecret', '', 'abc', 'repository_example');
        add_to_config_log('webhook_token', 'a', 'b', 'local_example');
        add_to_config_log('maxbytes', '1024', '2048', 'core');

        $lines = $this->lines_for('\core\event\config_log_created');
        $this->assertCount(4, $lines);
        foreach (array_slice($lines, 0, 3) as $line) {
            $this->assertSame('[redacted]', $line['details']['value'], $line['details']['setting']);
            $this->assertSame('[redacted]', $line['other']['value']);
            $this->assertStringNotContainsString('sk-new', json_encode($line));
        }
        $this->assertSame('', $lines[1]['details']['old_value'], 'An empty old value is not a secret');
        $this->assertSame('1024', $lines[3]['details']['old_value']);
        $this->assertSame('2048', $lines[3]['details']['value']);
        $raw = file_get_contents($this->file);
        $this->assertStringNotContainsString('sk-old-1234', $raw);
        $this->assertStringNotContainsString('sk-new-5678', $raw);
    }

    /**
     * Logged in as someone else: the real user is in the line.
     */
    public function test_login_as_names_the_real_user(): void {
        $this->setAdminUser();
        $user = $this->getDataGenerator()->create_user(['username' => 'yacine.amrani']);
        $course = $this->getDataGenerator()->create_course();
        \core\session\manager::loginas($user->id, \context_system::instance());

        \core\event\user_password_updated::create_from_user($user)->trigger();

        $line = $this->lines_for('\core\event\user_password_updated')[0];
        $this->assertSame('yacine.amrani', $line['user']['name']);
        $this->assertSame(['id' => (int) get_admin()->id, 'name' => 'admin'], $line['user']['realuser']);
    }

    /**
     * A destination that cannot be written must never break the page that caused the event.
     */
    public function test_unwritable_file_does_not_break_the_page(): void {
        global $CFG;
        // A file where the folder should be: nothing can be created under it.
        file_put_contents($CFG->dataroot . '/blocked', 'x');
        set_config('filepath', $CFG->dataroot . '/blocked/siem.log', 'logstore_siem');
        get_log_manager(true);

        \core\event\user_login_failed::create(['userid' => 0, 'other' => ['username' => 'x', 'reason' => 1]])->trigger();

        $this->assertDebuggingCalled();
        $this->assertFileDoesNotExist($CFG->dataroot . '/blocked/siem.log');
    }

    /**
     * The file is under the data root unless config.php names another one.
     */
    public function test_default_file(): void {
        global $CFG;
        $this->assertSame($CFG->dataroot . '/siem/moodle-siem.log', \logstore_siem\local\destination::file_path());
        set_config('filepath', '/var/log/moodle/siem.log', 'logstore_siem');
        $this->assertSame('/var/log/moodle/siem.log', \logstore_siem\local\destination::file_path());
    }

    /**
     * The test event goes to every chosen destination and says what happened to each.
     */
    public function test_send_test_event(): void {
        $this->setAdminUser();
        $results = \logstore_siem\local\destination::send_test();

        $this->assertSame(['file' => true], array_map(fn($r) => $r['ok'], $results));
        $line = $this->lines()[0];
        $this->assertSame('logstore_siem_test', $line['event']['name']);
        $this->assertSame('admin', $line['user']['name']);
    }

    /**
     * Every listed event is a real event class: a misspelt name would drop that event without a sound.
     */
    public function test_listed_events_exist(): void {
        $names = array_unique(array_merge(
            \logstore_siem\local\record::SECURITY_EVENTS,
            \logstore_siem\local\record::FAILURE_EVENTS
        ));
        foreach ($names as $name) {
            $this->assertTrue(class_exists($name), "$name does not exist");
            $this->assertTrue(is_subclass_of($name, \core\event\base::class), "$name is not an event");
        }
        foreach (\logstore_siem\local\record::FAILURE_EVENTS as $name) {
            $this->assertTrue(\logstore_siem\local\record::is_security_event($name), "$name is a failure but not listed");
        }
    }

    /**
     * Names that hold secrets are caught, names that only contain the letters are not.
     */
    public function test_secret_setting_names(): void {
        foreach (
            ['password', 'smtppass', 'clientsecret', 'apikey', 'api_key', 'licensekey', 'accesskey', 'sharedkey',
                'privatekey', 'webhook_token', 'key', 'secretphrase'] as $name
        ) {
            $this->assertTrue(\logstore_siem\local\record::is_secret_setting($name), $name);
        }
        foreach (['maxbytes', 'keepalive', 'theme', 'keywords', 'monkeysupport', 'siteadmins'] as $name) {
            $this->assertFalse(\logstore_siem\local\record::is_secret_setting($name), $name);
        }
    }

    /**
     * Writing to both: the file still gets the line, and sending to syslog raises nothing even with no syslog daemon.
     */
    public function test_file_and_syslog(): void {
        set_config('destination', 'both', 'logstore_siem');
        get_log_manager(true);

        \core\event\user_login_failed::create(['userid' => 0, 'other' => ['username' => 'x', 'reason' => 1]])->trigger();

        $this->assertCount(1, $this->lines());
        $this->assertSame(['file', 'syslog'], \logstore_siem\local\destination::chosen());
    }
}
