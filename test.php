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
 * Send a test line to the chosen destinations and show what happened to each.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require(__DIR__ . '/../../../../../config.php');

use logstore_siem\local\destination;

require_login();
$context = context_system::instance();
require_capability('moodle/site:config', $context);

$url = new moodle_url('/admin/tool/log/store/siem/test.php');
$PAGE->set_url($url);
$PAGE->set_context($context);
$PAGE->set_pagelayout('admin');
$title = get_string('testpage', 'logstore_siem');
$PAGE->set_title($title);
$PAGE->set_heading($SITE->fullname);
$PAGE->navbar->add(
    get_string('pluginname', 'logstore_siem'),
    new moodle_url('/admin/settings.php', ['section' => 'logsettingsiem'])
);
$PAGE->navbar->add($title);

$results = null;
if (optional_param('send', false, PARAM_BOOL) && confirm_sesskey()) {
    $results = destination::send_test();
}

echo $OUTPUT->header();
echo $OUTPUT->heading($title);

if (!in_array('logstore_siem', explode(',', (string) get_config('tool_log', 'enabled_stores')), true)) {
    $manage = html_writer::link(
        new moodle_url('/admin/settings.php', ['section' => 'managelogging']),
        get_string('managelogging', 'tool_log')
    );
    echo $OUTPUT->notification(get_string('notenabled', 'logstore_siem', $manage), 'warning', false);
}

if ($results !== null) {
    foreach ($results as $name => $result) {
        $a = (object) ['where' => s($result['where']), 'error' => s((string) $result['error'])];
        echo $result['ok']
            ? $OUTPUT->notification(get_string('testsent', 'logstore_siem', $a), 'success', false)
            : $OUTPUT->notification(get_string('testfailed', 'logstore_siem', $a), 'error', false);
    }
}

echo html_writer::tag('p', get_string('testintro', 'logstore_siem'));
$items = [];
foreach (destination::chosen() as $name) {
    $where = $name === 'file' ? destination::file_path() : 'syslog, ' . destination::facility_name();
    $items[] = get_string('destination' . $name, 'logstore_siem') . ': ' . html_writer::tag('code', s($where));
}
echo html_writer::alist($items, ['class' => 'logstore-siem-destinations']);

echo html_writer::start_tag('form', ['method' => 'post', 'action' => $url->out(false)]);
echo html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'sesskey', 'value' => sesskey()]);
echo html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'send', 'value' => 1]);
echo html_writer::tag('button', get_string('sendtest', 'logstore_siem'), ['type' => 'submit', 'class' => 'btn btn-primary']);
echo html_writer::end_tag('form');

echo $OUTPUT->footer();
