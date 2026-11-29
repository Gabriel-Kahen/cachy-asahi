/* SPDX-License-Identifier: MIT */
/* Exercise the real ScreenCast portal on a caller-owned fixture desktop. */
#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define PORTAL "org.freedesktop.portal.Desktop"
#define DESKTOP "/org/freedesktop/portal/desktop"
#define SCREENCAST "org.freedesktop.portal.ScreenCast"
#define REQUEST "org.freedesktop.portal.Request"
#define SESSION "org.freedesktop.portal.Session"
#define BUS "org.freedesktop.DBus"
#define BUS_PATH "/org/freedesktop/DBus"
#define CALL_MS 3000

struct response {
    GMainLoop *loop;
    GVariant *data;
    guint32 status;
    gboolean duplicate;
};

static void on_response(GDBusConnection *connection, const gchar *sender, const gchar *path,
                        const gchar *iface, const gchar *member, GVariant *parameters, gpointer data)
{
    (void)connection;
    (void)sender;
    (void)path;
    (void)iface;
    (void)member;
    struct response *response = data;
    if (!g_variant_is_of_type(parameters, G_VARIANT_TYPE("(ua{sv})")) || response->data) {
        response->duplicate = TRUE;
    } else {
        g_variant_get(parameters, "(u@a{sv})", &response->status, &response->data);
    }
    g_main_loop_quit(response->loop);
}

static gboolean deadline(gpointer data)
{
    g_main_loop_quit(data);
    return G_SOURCE_CONTINUE;
}

static GVariant *call(GDBusConnection *bus, const char *owner, const char *path, const char *iface,
                      const char *method, GVariant *parameters, const char *type)
{
    g_autoptr(GError) error = NULL;
    GVariant *reply = g_dbus_connection_call_sync(bus, owner, path, iface, method, parameters,
         G_VARIANT_TYPE(type), G_DBUS_CALL_FLAGS_NO_AUTO_START, CALL_MS, NULL, &error);
    if (!reply)
        fprintf(stderr, "%s failed: %s\n", method, error->message);
    return reply;
}

static GVariant *request(GDBusConnection *bus, const char *owner, const char *method,
                         const char *sender, const char *token, GVariant *params, guint seconds)
{
    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    struct response response = { .loop = loop };
    g_autofree char *path = g_strdup_printf("/org/freedesktop/portal/desktop/request/%s/%s", sender, token);

    /* Install the unique-sender/path match before sending the request. */
    guint subscription = g_dbus_connection_signal_subscribe(bus, owner, REQUEST, "Response", path, NULL,
                                                           G_DBUS_SIGNAL_FLAGS_NONE, on_response, &response, NULL);
    g_autoptr(GVariant) immediate = call(bus, owner, DESKTOP, SCREENCAST, method, params, "(o)");
    const char *returned = NULL;
    if (immediate)
        g_variant_get(immediate, "(&o)", &returned);
    if (g_strcmp0(returned, path) == 0) {
        printf("QT629_PORTAL_REQUEST %s %s\n", method, path);
        fflush(stdout);
        guint timer = g_timeout_add_seconds(seconds, deadline, loop);
        g_main_loop_run(loop);
        g_source_remove(timer);
    }
    g_dbus_connection_signal_unsubscribe(bus, subscription);
    if (!response.data || response.duplicate || response.status != 0) {
        fprintf(stderr, "%s lacked a successful correlated portal Response (status=%u)\n", method, response.status);
        if (!response.data && g_strcmp0(returned, path) == 0) {
            g_autoptr(GVariant) cleanup = call(bus, owner, path, REQUEST, "Close", NULL, "()");
        }
        g_clear_pointer(&response.data, g_variant_unref);
    }
    return response.data;
}

static char *unique_owner(GDBusConnection *bus, const char *service, guint32 expected_pid)
{
    g_autoptr(GVariant) name = call(bus, BUS, BUS_PATH, BUS, "GetNameOwner", g_variant_new("(s)", service), "(s)");
    if (!name)
        return NULL;
    const char *owner;
    g_variant_get(name, "(&s)", &owner);
    if (!g_dbus_is_unique_name(owner))
        return NULL;
    g_autoptr(GVariant) pid = call(bus, BUS, BUS_PATH, BUS, "GetConnectionUnixProcessID", g_variant_new("(s)", owner), "(u)");
    guint32 actual = 0;
    if (pid)
        g_variant_get(pid, "(u)", &actual);
    return actual == expected_pid ? g_strdup(owner) : NULL;
}

static gboolean remote_fd(GDBusConnection *bus, const char *owner, const char *session)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(GUnixFDList) fds = NULL;
    g_autoptr(GVariant) reply = g_dbus_connection_call_with_unix_fd_list_sync(
        bus, owner, DESKTOP, SCREENCAST, "OpenPipeWireRemote",
        g_variant_new("(o@a{sv})", session, g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0)),
        G_VARIANT_TYPE("(h)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, CALL_MS, NULL, &fds, NULL, &error);
    int index = -1;
    if (reply)
        g_variant_get(reply, "(h)", &index);
    if (index != 0 || !fds || g_unix_fd_list_get_length(fds) != 1)
        return FALSE;
    int fd = g_unix_fd_list_get(fds, index, &error);
    return fd >= 0 && close(fd) == 0;
}

static guint32 one_monitor(GVariant *reply)
{
    g_autoptr(GVariant) streams = g_variant_lookup_value(reply, "streams", G_VARIANT_TYPE("a(ua{sv})"));
    g_autoptr(GVariant) restore = g_variant_lookup_value(reply, "restore_token", NULL);
    if (!streams || g_variant_n_children(streams) != 1 || restore)
        return 0;
    g_autoptr(GVariant) props = NULL;
    guint32 node = 0, type = 0;
    g_variant_get_child(streams, 0, "(u@a{sv})", &node, &props);
    return g_variant_lookup(props, "source_type", "u", &type) && type == 1 ? node : 0;
}

int main(int argc, char **argv)
{
    const char *address = g_getenv("DBUS_SESSION_BUS_ADDRESS");
    guint64 expected_pid = argc == 3 ? g_ascii_strtoull(argv[2], NULL, 10) : 0;
    if (argc != 3 || !g_regex_match_simple("\\A[0-9a-f]{32}\\z", argv[1], 0, 0) ||
        !g_regex_match_simple("\\A[1-9][0-9]{0,9}\\z", argv[2], 0, 0) || expected_pid > G_MAXUINT32 ||
        !address || !g_str_has_prefix(address, "unix:path=/") || strpbrk(address, ",;") ||
        getuid() != 65534 || geteuid() != 65534 || getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0) {
        fputs("Expected a private ordinary-user bus, nonce and portal PID\n", stderr);
        return 2;
    }

    g_autoptr(GError) error = NULL;
    g_autoptr(GDBusConnection) bus = g_dbus_connection_new_for_address_sync(address,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
        NULL, NULL, &error);
    g_autofree char *owner = bus ? unique_owner(bus, PORTAL, (guint32)expected_pid) : NULL;
    if (!owner || !g_dbus_connection_get_unique_name(bus)) {
        fputs("The selected desktop portal does not own the private bus name\n", stderr);
        return 2;
    }

    g_autofree char *sender = g_strdup(g_dbus_connection_get_unique_name(bus) + 1);
    g_strdelimit(sender, ".", '_');
    g_autofree char *create = g_strdup_printf("create_%s", argv[1]);
    g_autofree char *select = g_strdup_printf("select_%s", argv[1]);
    g_autofree char *start = g_strdup_printf("start_%s", argv[1]);
    g_autofree char *session_token = g_strdup_printf("session_%s", argv[1]);
    g_autofree char *session = g_strdup_printf("/org/freedesktop/portal/desktop/session/%s/%s", sender, session_token);

    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(create));
    g_variant_builder_add(&opts, "{sv}", "session_handle_token", g_variant_new_string(session_token));
    g_autoptr(GVariant) created = request(bus, owner, "CreateSession", sender, create, g_variant_new("(a{sv})", &opts), 5);
    const char *actual_session = NULL;
    if (!created || !g_variant_lookup(created, "session_handle", "&s", &actual_session) ||
        g_strcmp0(actual_session, session) != 0)
        return 1;

    g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(select));
    g_variant_builder_add(&opts, "{sv}", "types", g_variant_new_uint32(1));
    g_variant_builder_add(&opts, "{sv}", "multiple", g_variant_new_boolean(FALSE));
    g_variant_builder_add(&opts, "{sv}", "persist_mode", g_variant_new_uint32(0));
    g_autoptr(GVariant) selected = request(bus, owner, "SelectSources", sender, select, g_variant_new("(oa{sv})", session, &opts), 20);

    guint32 node = 0;
    gboolean opened = FALSE;
    if (selected) {
        g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(start));
        g_autoptr(GVariant) started = request(bus, owner, "Start", sender, start, g_variant_new("(osa{sv})", session, "", &opts), 20);
        if (started && (node = one_monitor(started)) != 0)
            opened = remote_fd(bus, owner, session);
    }

    g_autoptr(GVariant) closed = call(bus, owner, session, SESSION, "Close", NULL, "()");
    g_autofree char *final_owner = unique_owner(bus, PORTAL, (guint32)expected_pid);
    if (!opened || !closed || g_strcmp0(owner, final_owner) != 0)
        return 1;
    printf("QT629_PORTAL_STREAM_SESSION_CLOSED %s %u %s %u\n", argv[1], (guint32)expected_pid, owner, node);
    return 0;
}
