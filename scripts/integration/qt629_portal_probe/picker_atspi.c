/* SPDX-License-Identifier: MIT */
/* Inspect the selected, separately supervised Hyprland picker on a private bus. */
#include <atspi/atspi.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct observation {
    AtspiAccessible *window;
    AtspiAccessible *screen;
    AtspiAccessible *restore;
    guint budget;
    const char *screen_name;
};

static GError *error;

static void require(gboolean valid, const char *message)
{
    if (!valid || error) {
        fprintf(stderr, "Picker accessibility refused: %s%s%s\n", message, error ? ": " : "",
                error ? error->message : "");
        g_clear_error(&error);
        _exit(2);
    }
}

static void take(AtspiAccessible **slot, AtspiAccessible *node)
{
    require(!*slot, "ambiguous picker node");
    *slot = g_object_ref(node);
}

static void inspect(AtspiAccessible *node, guint depth, struct observation *seen)
{
    require(depth < 12 && seen->budget > 0, "accessible tree exceeded its bounds");
    --seen->budget;
    g_autofree char *name = atspi_accessible_get_name(node, &error);
    require(name != NULL && strlen(name) <= 256, "invalid accessible name");
    AtspiRole role = atspi_accessible_get_role(node, &error);
    require(role != ATSPI_ROLE_INVALID, "invalid accessible role");
    if (role == ATSPI_ROLE_FRAME && strcmp(name, "Select what to share") == 0)
        take(&seen->window, node);
    if (role == ATSPI_ROLE_BUTTON && strcmp(name, seen->screen_name) == 0)
        take(&seen->screen, node);
    if (role == ATSPI_ROLE_CHECK_BOX && strcmp(name, "Allow a restore token") == 0)
        take(&seen->restore, node);

    gint children = atspi_accessible_get_child_count(node, &error);
    require(children >= 0 && children <= 32, "invalid accessible child count");
    for (gint i = 0; i < children; i++) {
        AtspiAccessible *child = atspi_accessible_get_child_at_index(node, i, &error);
        require(child != NULL, "missing accessible child");
        inspect(child, depth + 1, seen);
        g_object_unref(child);
    }
}

static gboolean has_state(AtspiAccessible *node, AtspiStateType state)
{
    AtspiStateSet *states = atspi_accessible_get_state_set(node);
    require(states && !atspi_state_set_contains(states, ATSPI_STATE_DEFUNCT), "defunct picker node");
    gboolean present = atspi_state_set_contains(states, state);
    g_object_unref(states);
    return present;
}

int main(int argc, char **argv)
{
    const char *address = g_getenv("AT_SPI_BUS_ADDRESS");
    require(argc == 4 && g_regex_match_simple("\\A[1-9][0-9]{0,9}\\z", argv[1], 0, 0) &&
            g_regex_match_simple("\\AScreen 0 at 0, 0 \\([0-9]{2,4}x[0-9]{2,4}\\) \\([A-Za-z0-9_-]+\\)\\z", argv[2], 0, 0)
            && (!strcmp(argv[3], "inspect") || !strcmp(argv[3], "focus") || !strcmp(argv[3], "select"))
            && address && g_str_has_prefix(address, "unix:path=/") && !strpbrk(address, ",;")
            && getuid() == 65534 && geteuid() == 65534 && getgid() == 65534 && getegid() == 65534,
            "expected caller-owned picker PID, monitor label, action and accessibility bus");
    guint64 pid = g_ascii_strtoull(argv[1], NULL, 10);
    require(pid <= G_MAXUINT, "picker PID exceeds its range");
    alarm(5);
    atspi_set_timeout(800, 800);
    require(atspi_init() == 0, "AT-SPI initialization");
    AtspiAccessible *desktop = atspi_get_desktop(0);
    require(desktop != NULL, "private AT-SPI desktop");
    gint count = atspi_accessible_get_child_count(desktop, &error);
    require(count >= 0 && count <= 8, "application count exceeded its bound");
    AtspiAccessible *picker = NULL;
    for (gint i = 0; i < count; i++) {
        AtspiAccessible *app = atspi_accessible_get_child_at_index(desktop, i, &error);
        require(app != NULL, "missing application");
        guint owner = atspi_accessible_get_process_id(app, &error);
        require(!error, "missing application PID");
        if (owner == pid)
            take(&picker, app);
        g_object_unref(app);
    }
    g_object_unref(desktop);
    if (!picker) {
        atspi_exit();
        return 75;
    }

    struct observation seen = { .budget = 128, .screen_name = argv[2] };
    inspect(picker, 0, &seen);
    g_object_unref(picker);
    if (!seen.window || !seen.screen || !seen.restore ||
        !has_state(seen.window, ATSPI_STATE_ACTIVE) || !has_state(seen.screen, ATSPI_STATE_SHOWING)) {
        g_clear_object(&seen.window);
        g_clear_object(&seen.screen);
        g_clear_object(&seen.restore);
        atspi_exit();
        return 75;
    }
    require(has_state(seen.screen, ATSPI_STATE_FOCUSABLE) && has_state(seen.screen, ATSPI_STATE_ENABLED)
            && !has_state(seen.restore, ATSPI_STATE_CHECKED), "unexpected focus or persistence policy");
    gboolean focused = has_state(seen.screen, ATSPI_STATE_FOCUSED);
    if (!strcmp(argv[3], "focus") && !focused) {
        AtspiComponent *component = atspi_accessible_get_component_iface(seen.screen);
        require(component != NULL && atspi_component_grab_focus(component, &error), "monitor button refused focus");
        g_object_unref(component);
    } else if (!strcmp(argv[3], "select")) {
        require(focused, "monitor button lacks independently observable focus");
        AtspiAction *action = atspi_accessible_get_action_iface(seen.screen);
        require(action != NULL, "monitor button has no actions");
        gint actions = atspi_action_get_n_actions(action, &error);
        require(actions > 0 && actions <= 8, "unexpected monitor button action count");
        gint press = -1;
        for (gint i = 0; i < actions; i++) {
            g_autofree char *name = atspi_action_get_action_name(action, i, &error);
            require(name != NULL, "missing monitor button action");
            if (strcmp(name, "Press") == 0) {
                require(press < 0, "ambiguous monitor button action");
                press = i;
            }
        }
        require(press >= 0 && atspi_action_do_action(action, press, &error), "monitor button rejected Press");
        g_object_unref(action);
    }

    printf("QT629_PICKER %u frame push-button check-box %s %s\n", (guint)pid,
           focused ? "focused" : "unfocused", argv[3]);
    g_object_unref(seen.window);
    g_object_unref(seen.screen);
    g_object_unref(seen.restore);
    return atspi_exit() == 0 ? 0 : 2;
}
