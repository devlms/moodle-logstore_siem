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

namespace logstore_siem\privacy;

use core_privacy\local\metadata\collection;
use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\contextlist;
use core_privacy\local\request\userlist;

/**
 * Privacy provider. Lines leave Moodle for a file or the system log that Moodle cannot read back, so it can
 * neither export nor delete them: the site's SIEM retention rules apply there.
 *
 * @package    logstore_siem
 * @copyright  2026 DevLMS
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \tool_log\local\privacy\logstore_provider,
    \tool_log\local\privacy\logstore_userlist_provider {
    /**
     * What is written and where it goes.
     *
     * @param collection $collection
     * @return collection
     */
    public static function get_metadata(collection $collection): collection {
        $collection->add_external_location_link('siem', [
            'userid' => 'privacy:metadata:siem:userid',
            'username' => 'privacy:metadata:siem:username',
            'relateduserid' => 'privacy:metadata:siem:relateduserid',
            'realuserid' => 'privacy:metadata:siem:realuserid',
            'ip' => 'privacy:metadata:siem:ip',
            'timecreated' => 'privacy:metadata:siem:timecreated',
            'other' => 'privacy:metadata:siem:other',
        ], 'privacy:metadata:siem');
        return $collection;
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param contextlist $contextlist
     * @param int $userid
     */
    public static function add_contexts_for_userid(contextlist $contextlist, $userid) {
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param approved_contextlist $contextlist
     */
    public static function export_user_data(approved_contextlist $contextlist) {
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param \context $context
     */
    public static function delete_data_for_all_users_in_context(\context $context) {
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param approved_contextlist $contextlist
     */
    public static function delete_data_for_user(approved_contextlist $contextlist) {
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param userlist $userlist
     */
    public static function add_userids_for_context(userlist $userlist) {
    }

    /**
     * Nothing is kept in Moodle.
     *
     * @param approved_userlist $userlist
     */
    public static function delete_data_for_userlist(approved_userlist $userlist) {
    }
}
