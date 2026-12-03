@logstore @logstore_siem
Feature: Security events reach the SIEM log
  In order to see attacks and risky changes in our SIEM
  As a site administrator
  I need sign-in failures, role changes and new site administrators written as JSON lines

  Background:
    Given the following "users" exist:
      | username     | firstname | lastname | email                    |
      | nadia.ferhat | Nadia     | Ferhat   | nadia.ferhat@example.com |
      | amira.haddad | Amira     | Haddad   | amira.haddad@example.com |
    And the following "courses" exist:
      | fullname        | shortname |
      | Network Defence | NET101    |
    And the following config values are set as admin:
      | enabled_stores | logstore_standard,logstore_siem | tool_log |
    And the SIEM log is empty

  Scenario: A failed sign-in is written as a failure with the username as typed
    Given I visit "/login/index.php"
    And I set the field "Username" to "mallory<script>"
    And I set the field "Password" to "not-the-password"
    When I press "Log in"
    Then the SIEM log has a "user_login_failed" line with:
      | event.outcome   | failure          |
      | event.security  | true             |
      | other.username  | mallory<script>  |
      | user.id         | 0                |

  @javascript
  Scenario: A role given on the participants page names the admin, the student and the role
    Given I log in as "admin"
    And I am on "Network Defence" course homepage
    And I navigate to course participants
    When I enrol "Amira Haddad" user as "Student"
    Then the SIEM log has a "role_assigned" line with:
      | user.name         | admin        |
      | related_user.name | amira.haddad |
      | details.role      | student      |

  Scenario: Adding a site administrator names who was added
    Given I log in as "admin"
    And I navigate to "Users > Permissions > Site administrators" in site administration
    And I set the field "addselect" to "Nadia Ferhat (nadia.ferhat@example.com)"
    And I press "add"
    When I press "Continue"
    Then the SIEM log has a "config_log_created" line with:
      | details.setting             | siteadmins   |
      | details.admins_added.0.name | nadia.ferhat |
      | details.admins_removed      | []           |

  Scenario: The test page writes a test line and says where
    Given I log in as "admin"
    And I navigate to "Plugins > Logging > Security log for SIEM" in site administration
    And I follow "send a test line"
    When I press "Send a test line"
    Then I should see "Test line written to"
    And I should see "siem/moodle-siem.log"
    And the SIEM log has a "logstore_siem_test" line with:
      | user.name     | admin   |
      | event.outcome | success |

  Scenario: The test page says when the store is not turned on
    Given the following config values are set as admin:
      | enabled_stores | logstore_standard | tool_log |
    And I log in as "admin"
    When I visit "/admin/tool/log/store/siem/test.php"
    Then I should see "This store is not turned on"
