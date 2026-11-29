/* SPDX-License-Identifier: MIT */
/* Exercise the real ScreenCast portal on a caller-owned fixture desktop. */
#define _GNU_SOURCE
#include <errno.h>
#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>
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
#define FRAME_MS 8000
#define MAX_SIDE 4096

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

static int remote_fd(GDBusConnection *bus, const char *owner, const char *session)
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
        return -1;
    return g_unix_fd_list_get(fds, index, &error);
}

struct frame {
    struct pw_stream *stream;
    struct spa_rectangle size;
    gboolean negotiated, failed;
    char sha256[65];
};

static gboolean packed_rgb(enum spa_video_format format)
{
    switch (format) {
    case SPA_VIDEO_FORMAT_RGBA: case SPA_VIDEO_FORMAT_RGBx:
    case SPA_VIDEO_FORMAT_BGRA: case SPA_VIDEO_FORMAT_BGRx:
    case SPA_VIDEO_FORMAT_ARGB: case SPA_VIDEO_FORMAT_xRGB:
    case SPA_VIDEO_FORMAT_ABGR: case SPA_VIDEO_FORMAT_xBGR:
        return TRUE;
    default:
        return FALSE;
    }
}

static void stream_state(void *data, enum pw_stream_state old, enum pw_stream_state state, const char *error)
{
    (void)old;
    struct frame *frame = data;
    if (state == PW_STREAM_STATE_ERROR) {
        fprintf(stderr, "PipeWire stream failed: %s\n", error ? error : "unknown");
        frame->failed = TRUE;
    }
}

static void stream_format(void *data, uint32_t id, const struct spa_pod *param)
{
    struct frame *frame = data;
    if (id != SPA_PARAM_Format)
        return;
    frame->negotiated = FALSE;
    if (!param)
        return;

    uint32_t type, subtype;
    struct spa_video_info_raw info = {0};
    if (spa_format_parse(param, &type, &subtype) < 0 || type != SPA_MEDIA_TYPE_video ||
        subtype != SPA_MEDIA_SUBTYPE_raw || spa_format_video_raw_parse(param, &info) < 0 ||
        info.size.width != frame->size.width || info.size.height != frame->size.height ||
        !packed_rgb(info.format)) {
        frame->failed = TRUE;
        return;
    }

    unsigned char raw[256];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(raw, sizeof(raw));
    const struct spa_pod *buffers = spa_pod_builder_add_object(&builder, SPA_TYPE_OBJECT_ParamBuffers,
        SPA_PARAM_Buffers, SPA_PARAM_BUFFERS_blocks, SPA_POD_Int(1), SPA_PARAM_BUFFERS_dataType,
        SPA_POD_CHOICE_FLAGS_Int((1u << SPA_DATA_MemFd) | (1u << SPA_DATA_MemPtr)));
    frame->negotiated = pw_stream_update_params(frame->stream, &buffers, 1) >= 0;
    frame->failed = !frame->negotiated;
}

static gboolean hash_frame(struct frame *frame, const struct spa_buffer *buffer)
{
    if (!buffer || buffer->n_datas != 1 || !buffer->datas)
        return FALSE;
    const struct spa_data *pixels = &buffer->datas[0];
    const struct spa_chunk *chunk = pixels->chunk;
    uint32_t row_bytes = frame->size.width * 4;
    if (!pixels->data || !chunk || (pixels->type != SPA_DATA_MemFd && pixels->type != SPA_DATA_MemPtr) ||
        (chunk->flags & (SPA_CHUNK_FLAG_CORRUPTED | SPA_CHUNK_FLAG_EMPTY)) ||
        chunk->stride < (int32_t)row_bytes || chunk->offset > pixels->maxsize ||
        chunk->size > pixels->maxsize - chunk->offset ||
        (uint64_t)(frame->size.height - 1) * chunk->stride + row_bytes > chunk->size)
        return FALSE;
    const unsigned char *row = (const unsigned char *)pixels->data + chunk->offset;
    g_autoptr(GChecksum) checksum = g_checksum_new(G_CHECKSUM_SHA256);
    for (uint32_t y = 0; y < frame->size.height; ++y)
        g_checksum_update(checksum, row + (size_t)y * chunk->stride, row_bytes);
    g_strlcpy(frame->sha256, g_checksum_get_string(checksum), sizeof(frame->sha256));
    return TRUE;
}

static void stream_process(void *data)
{
    struct frame *frame = data;
    struct pw_buffer *buffer = pw_stream_dequeue_buffer(frame->stream);
    if (buffer) {
        if (frame->negotiated && !frame->sha256[0])
            hash_frame(frame, buffer->buffer);
        if (pw_stream_queue_buffer(frame->stream, buffer) < 0)
            frame->failed = TRUE;
    }
}

static gboolean capture_frame(int fd, uint32_t node, struct frame *frame)
{
    static const struct pw_stream_events events = {
        PW_VERSION_STREAM_EVENTS, .state_changed = stream_state, .param_changed = stream_format,
        .process = stream_process,
    };
    pw_init(NULL, NULL);
    struct pw_main_loop *main_loop = pw_main_loop_new(NULL);
    struct pw_loop *loop = main_loop ? pw_main_loop_get_loop(main_loop) : NULL;
    struct pw_context *context = loop ? pw_context_new(loop, NULL, 0) : NULL;
    struct pw_core *core = context ? pw_context_connect_fd(context, fd, NULL, 0) : NULL;
    if (!context)
        close(fd);
    if (core) {
        frame->stream = pw_stream_new(core, "Cachy-Asahi portal screen fixture",
            pw_properties_new(PW_KEY_MEDIA_TYPE, "Video", PW_KEY_MEDIA_CATEGORY, "Capture",
                PW_KEY_MEDIA_ROLE, "Screen", PW_KEY_NODE_NAME, "cachy-asahi-portal-frame",
                "node.dont-fallback", "true", NULL));
    }
    if (frame->stream) {
        struct spa_hook listener;
        unsigned char raw[512];
        struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(raw, sizeof(raw));
        const struct spa_pod *format = spa_pod_builder_add_object(&builder, SPA_TYPE_OBJECT_Format,
            SPA_PARAM_EnumFormat, SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
            SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw), SPA_FORMAT_VIDEO_format,
            SPA_POD_CHOICE_ENUM_Id(9, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_RGBx,
                SPA_VIDEO_FORMAT_BGRA, SPA_VIDEO_FORMAT_RGBA, SPA_VIDEO_FORMAT_xRGB, SPA_VIDEO_FORMAT_xBGR,
                SPA_VIDEO_FORMAT_ARGB, SPA_VIDEO_FORMAT_ABGR),
            SPA_FORMAT_VIDEO_size, SPA_POD_Rectangle(&frame->size));
        pw_loop_enter(loop);
        pw_stream_add_listener(frame->stream, &listener, &events, frame);
        enum pw_stream_flags flags = PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS |
                                     PW_STREAM_FLAG_DONT_RECONNECT;
        frame->failed = pw_stream_connect(frame->stream, PW_DIRECTION_INPUT, node, flags, &format, 1) < 0;
        gint64 end = g_get_monotonic_time() + FRAME_MS * G_TIME_SPAN_MILLISECOND;
        while (!frame->failed && !frame->sha256[0]) {
            gint64 remaining = end - g_get_monotonic_time();
            if (remaining <= 0)
                break;
            int result = pw_loop_iterate(loop, (int)((remaining + 999) / 1000));
            frame->failed = result < 0 && result != -EINTR;
        }
        pw_stream_destroy(frame->stream);
        pw_loop_leave(loop);
    }
    if (core)
        pw_core_disconnect(core);
    if (context)
        pw_context_destroy(context);
    if (main_loop)
        pw_main_loop_destroy(main_loop);
    pw_deinit();
    return !frame->failed && frame->sha256[0];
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
    guint64 expected_pid = argc == 5 ? g_ascii_strtoull(argv[2], NULL, 10) : 0;
    guint64 width = argc == 5 ? g_ascii_strtoull(argv[3], NULL, 10) : 0;
    guint64 height = argc == 5 ? g_ascii_strtoull(argv[4], NULL, 10) : 0;
    if (argc != 5 || !g_regex_match_simple("\\A[0-9a-f]{32}\\z", argv[1], 0, 0) ||
        !g_regex_match_simple("\\A[1-9][0-9]{0,9}\\z", argv[2], 0, 0) || expected_pid > G_MAXUINT32 ||
        !g_regex_match_simple("\\A[1-9][0-9]{0,3}\\z", argv[3], 0, 0) || width > MAX_SIDE ||
        !g_regex_match_simple("\\A[1-9][0-9]{0,3}\\z", argv[4], 0, 0) || height > MAX_SIDE ||
        !address || !g_str_has_prefix(address, "unix:path=/") || strpbrk(address, ",;") ||
        getuid() != 65534 || geteuid() != 65534 || getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0) {
        fputs("Expected a private ordinary-user bus, nonce, portal PID and fixture width/height\n", stderr);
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
    gboolean captured = FALSE;
    struct frame frame = {.size = SPA_RECTANGLE(width, height)};
    if (selected) {
        g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(start));
        g_autoptr(GVariant) started = request(bus, owner, "Start", sender, start, g_variant_new("(osa{sv})", session, "", &opts), 20);
        if (started && (node = one_monitor(started)) != 0) {
            int fd = remote_fd(bus, owner, session);
            captured = fd >= 0 && capture_frame(fd, node, &frame);
        }
    }

    g_autoptr(GVariant) closed = call(bus, owner, session, SESSION, "Close", NULL, "()");
    g_autofree char *final_owner = unique_owner(bus, PORTAL, (guint32)expected_pid);
    if (!captured)
        fputs("No complete frame from the selected PipeWire node\n", stderr);
    if (!captured || !closed || g_strcmp0(owner, final_owner) != 0)
        return 1;
    printf("QT629_PORTAL_FRAME_SESSION_CLOSED %s %u %s %u %ux%u %s\n",
           argv[1], (guint32)expected_pid, owner, node, frame.size.width, frame.size.height, frame.sha256);
    return 0;
}
