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
 * Settings for the SIEM log store.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

if ($hassiteconfig) {
    // The test page, hidden from the menu: it is reached from the link in the introduction below.
    $ADMIN->add('logging', new admin_externalpage(
        'logstoresiemtest',
        new lang_string('testpage', 'logstore_siem'),
        new moodle_url('/admin/tool/log/store/siem/test.php'),
        'moodle/site:config',
        true
    ));

    $settings->add(new admin_setting_heading(
        'logstore_siem/intro',
        '',
        new lang_string('intro', 'logstore_siem', (object) [
            'file' => s(\logstore_siem\local\destination::file_path()),
            'testurl' => (new moodle_url('/admin/tool/log/store/siem/test.php'))->out(),
        ])
    ));

    $settings->add(new admin_setting_configselect(
        'logstore_siem/scope',
        new lang_string('scope', 'logstore_siem'),
        new lang_string('scope_desc', 'logstore_siem'),
        'security',
        [
            'security' => new lang_string('scopesecurity', 'logstore_siem'),
            'changes' => new lang_string('scopechanges', 'logstore_siem'),
            'all' => new lang_string('scopeall', 'logstore_siem'),
        ]
    ));

    $settings->add(new admin_setting_configselect(
        'logstore_siem/destination',
        new lang_string('destination', 'logstore_siem'),
        new lang_string('destination_desc', 'logstore_siem'),
        'file',
        [
            'file' => new lang_string('destinationfile', 'logstore_siem'),
            'syslog' => new lang_string('destinationsyslog', 'logstore_siem'),
            'both' => new lang_string('destinationboth', 'logstore_siem'),
        ]
    ));

    $settings->add(new admin_setting_configselect(
        'logstore_siem/facility',
        new lang_string('facility', 'logstore_siem'),
        new lang_string('facility_desc', 'logstore_siem'),
        'local0',
        array_combine(\logstore_siem\local\destination::FACILITIES, \logstore_siem\local\destination::FACILITIES)
    ));

    $settings->add(new admin_setting_configtext(
        'logstore_siem/buffersize',
        new lang_string('buffersize', 'logstore_siem'),
        new lang_string('buffersize_desc', 'logstore_siem'),
        '50',
        PARAM_INT
    ));
}
