/* SPDX-License-Identifier: MIT */
/* Read the bounded accessibility tree for exactly one owned Qt process. */
#include <atspi/atspi.h>
#include <atspi/atspi-application.h>
#include <atspi/atspi-object.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static GError *error;

static void need(gboolean valid, const char *detail)
{
    if (!valid || error) {
        fprintf(stderr, "AT-SPI proof refused: %s%s%.120s\n", detail,
                error ? ": " : "", error ? error->message : "");
        g_clear_error(&error);
        exit(2);
    }
}

static void pending(void)
{
    atspi_exit();
    exit(75);
}

static AtspiAccessible *child(AtspiAccessible *parent, gint index)
{
    AtspiAccessible *node = atspi_accessible_get_child_at_index(parent, index, &error);
    need(node != NULL, "missing accessible child");
    return node;
}

static AtspiAccessible *named(AtspiAccessible *parent, const char *name, AtspiRole role, guint pid)
{
    AtspiAccessible *result = NULL;
    gint count = atspi_accessible_get_child_count(parent, &error);
    need(count >= 0 && count <= 8, "accessible child bound");
    for (gint i = 0; i < count; i++) {
        AtspiAccessible *node = child(parent, i);
        char *label = atspi_accessible_get_name(node, &error);
        need(label && strlen(label) <= 256, "accessible name bound");
        if (strcmp(label, name) == 0) {
            need(!result && atspi_accessible_get_role(node, &error) == role, "ambiguous name or wrong role");
            need(atspi_accessible_get_process_id(node, &error) == pid, "wrong accessible owner");
            result = g_object_ref(node);
        }
        g_free(label);
        g_object_unref(node);
    }
    return result;
}

static void state(AtspiAccessible *node, gboolean button, gboolean *showing, gboolean *focused)
{
    AtspiStateSet *states = atspi_accessible_get_state_set(node);
    need(states && !atspi_state_set_contains(states, ATSPI_STATE_DEFUNCT), "defunct accessible");
    *showing = atspi_state_set_contains(states, ATSPI_STATE_SHOWING) &&
               atspi_state_set_contains(states, ATSPI_STATE_VISIBLE);
    *focused = atspi_state_set_contains(states, ATSPI_STATE_FOCUSED);
    if (*showing && button)
        need(atspi_state_set_contains(states, ATSPI_STATE_FOCUSABLE) &&
             atspi_state_set_contains(states, ATSPI_STATE_ENABLED), "non-focusable or disabled button");
    g_object_unref(states);
}

static const char *path(AtspiAccessible *object, const char *bus)
{
    AtspiObject *node = ATSPI_OBJECT(object);
    need(node->app && node->app->bus_name && strcmp(node->app->bus_name, bus) == 0 &&
         node->path && strlen(node->path) <= 256 &&
         g_regex_match_simple("\\A(/[A-Za-z0-9_]+)+\\z", node->path, 0, 0),
         "accessible object path or bus differs");
    return node->path;
}

int main(int argc, char **argv)
{
    need(argc == 4 && g_regex_match_simple("\\A[0-9a-f]{32}\\z", argv[2], 0, 0), "probe arguments");
    gboolean target_phase = strcmp(argv[3], "after") == 0;
    need(target_phase || strcmp(argv[3], "before") == 0, "probe phase");
    char *end = NULL;
    guint64 value = g_ascii_strtoull(argv[1], &end, 10);
    need(g_regex_match_simple("\\A[1-9][0-9]{0,9}\\z", argv[1], 0, 0) &&
         value <= G_MAXUINT && end && !*end, "client PID");
    guint pid = (guint)value;
    const char *address = g_getenv("AT_SPI_BUS_ADDRESS");
    need(address && g_str_has_prefix(address, "unix:path=") &&
         g_strcmp0(address, g_getenv("DBUS_SESSION_BUS_ADDRESS")) == 0, "explicit private bus address");

    alarm(4);
    atspi_set_timeout(800, 800);
    need(atspi_init() == 0, "AT-SPI initialization");
    AtspiAccessible *desktop = atspi_get_desktop(0);
    need(desktop != NULL, "registry desktop");
    gint count = atspi_accessible_get_child_count(desktop, &error);
    need(count >= 0 && count <= 8, "registry application bound");
    AtspiAccessible *app = NULL;
    for (gint i = 0; i < count; i++) {
        AtspiAccessible *node = child(desktop, i);
        guint owner = atspi_accessible_get_process_id(node, &error);
        need(TRUE, "application PID");
        if (owner == pid) {
            need(!app && atspi_accessible_get_role(node, &error) == ATSPI_ROLE_APPLICATION, "ambiguous application");
            app = g_object_ref(node);
        }
        g_object_unref(node);
    }
    g_object_unref(desktop);
    if (!app)
        pending();
    AtspiObject *application = ATSPI_OBJECT(app);
    const char *bus = application->app ? application->app->bus_name : NULL;
    need(bus && g_regex_match_simple("\\A:[0-9]+\\.[0-9]+\\z", bus, 0, 0), "application unique bus name");

    char window_name[48], initial_name[48], target_name[48];
    snprintf(window_name, sizeof window_name, "Qt bridge %s", argv[2]);
    snprintf(initial_name, sizeof initial_name, "Initial %s", argv[2]);
    snprintf(target_name, sizeof target_name, "Target %s", argv[2]);
    AtspiAccessible *window = named(app, window_name, ATSPI_ROLE_DIALOG, pid);
    if (!window)
        pending();
    AtspiAccessible *initial = named(window, initial_name, ATSPI_ROLE_BUTTON, pid);
    AtspiAccessible *target = named(window, target_name, ATSPI_ROLE_BUTTON, pid);
    if (!initial || !target)
        pending();
    gboolean window_showing, window_focused, initial_showing, initial_focused, target_showing, target_focused;
    state(window, FALSE, &window_showing, &window_focused);
    state(initial, TRUE, &initial_showing, &initial_focused);
    state(target, TRUE, &target_showing, &target_focused);
    if (!window_showing || !initial_showing || !target_showing ||
        initial_focused == target_phase || target_focused != target_phase)
        pending();
    printf("{\"pid\":%u,\"bus\":\"%s\",\"phase\":\"%s\","
           "\"window\":{\"name\":\"%s\",\"role\":\"dialog\",\"path\":\"%s\"},"
           "\"initial\":{\"name\":\"%s\",\"role\":\"push-button\",\"path\":\"%s\",\"focused\":%s},"
           "\"target\":{\"name\":\"%s\",\"role\":\"push-button\",\"path\":\"%s\",\"focused\":%s}}\n",
           pid, bus, argv[3], window_name, path(window, bus),
           initial_name, path(initial, bus), initial_focused ? "true" : "false",
           target_name, path(target, bus), target_focused ? "true" : "false");
    g_object_unref(target);
    g_object_unref(initial);
    g_object_unref(window);
    g_object_unref(app);
    return atspi_exit() == 0 ? 0 : 2;
}
