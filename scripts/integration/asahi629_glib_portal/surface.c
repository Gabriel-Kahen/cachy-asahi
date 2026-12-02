// SPDX-License-Identifier: MIT
/* One nonce-titled xdg-shell surface and one callback from the expected peer. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <wayland-client.h>
#include "xdg-shell-client.h"

enum { WIDTH = 96, HEIGHT = 72, STRIDE = WIDTH * 4, BYTES = HEIGHT * STRIDE };
enum { OUTPUT_WIDTH = 1280, OUTPUT_HEIGHT = 800, OUTPUT_VERSION = 4 };
static const char output_name[] = "Virtual-1";

struct surface {
    struct wl_compositor *compositor;
    struct wl_shm *shm;
    struct xdg_wm_base *shell;
    struct wl_surface *window;
    struct wl_buffer *buffer;
    struct wl_output *output;
    uint32_t output_global;
    uint32_t serial;
    uint32_t time;
    unsigned entries;
    bool output_named;
    bool output_mode;
    bool output_done;
    bool on_output;
    bool invalid;
    bool frame_done;
    bool closed;
};

static int failure(const char *reason)
{
    fprintf(stderr, "Wayland surface held: %s\n", reason);
    return EXIT_FAILURE;
}

static void output_geometry(void *data, struct wl_output *output, int32_t x, int32_t y,
                            int32_t w, int32_t h, int32_t subpixel, const char *make, const char *model,
                            int32_t transform)
{
    (void)output; (void)x; (void)y; (void)w; (void)h; (void)subpixel; (void)make; (void)model;
    if (transform != WL_OUTPUT_TRANSFORM_NORMAL)
        ((struct surface *)data)->invalid = true;
}

static void output_mode(void *data, struct wl_output *output, uint32_t flags,
                        int32_t width, int32_t height, int32_t refresh)
{
    (void)output; (void)refresh;
    struct surface *surface = data;
    if (flags & WL_OUTPUT_MODE_CURRENT) {
        if (width != OUTPUT_WIDTH || height != OUTPUT_HEIGHT)
            surface->invalid = true;
        else
            surface->output_mode = true;
    }
}

static void output_done(void *data, struct wl_output *output)
{
    (void)output;
    ((struct surface *)data)->output_done = true;
}

static void output_scale(void *data, struct wl_output *output, int32_t factor)
{
    (void)output;
    if (factor != 1)
        ((struct surface *)data)->invalid = true;
}

static void output_named(void *data, struct wl_output *output, const char *name)
{
    (void)output;
    struct surface *surface = data;
    if (strcmp(name, output_name))
        surface->invalid = true;
    else
        surface->output_named = true;
}

static void output_description(void *data, struct wl_output *output, const char *description)
{
    (void)data; (void)output; (void)description;
}

static const struct wl_output_listener output_listener = {
    .geometry = output_geometry, .mode = output_mode, .done = output_done, .scale = output_scale,
    .name = output_named, .description = output_description,
};

static void surface_enter(void *data, struct wl_surface *window, struct wl_output *output)
{
    (void)window;
    struct surface *surface = data;
    if (output != surface->output || ++surface->entries != 1)
        surface->invalid = true;
    else
        surface->on_output = true;
}

static void surface_leave(void *data, struct wl_surface *window, struct wl_output *output)
{
    (void)window; (void)output;
    struct surface *surface = data;
    surface->on_output = false;
    surface->invalid = true;
}

static const struct wl_surface_listener window_listener = { .enter = surface_enter, .leave = surface_leave };

static void frame_done(void *data, struct wl_callback *callback, uint32_t time)
{
    struct surface *surface = data;
    surface->time = time;
    surface->frame_done = true;
    wl_callback_destroy(callback);
}

static const struct wl_callback_listener frame_listener = { .done = frame_done };

static void configured(void *data, struct xdg_surface *window, uint32_t serial)
{
    struct surface *surface = data;
    xdg_surface_ack_configure(window, serial);
    if (surface->serial)
        return;
    surface->serial = serial;
    struct wl_callback *frame = wl_surface_frame(surface->window);
    wl_callback_add_listener(frame, &frame_listener, surface);
    wl_surface_attach(surface->window, surface->buffer, 0, 0);
    wl_surface_damage(surface->window, 0, 0, WIDTH, HEIGHT);
    wl_surface_commit(surface->window);
}

static const struct xdg_surface_listener surface_listener = { .configure = configured };

static void toplevel_configured(void *data, struct xdg_toplevel *object, int32_t width,
                                int32_t height, struct wl_array *states)
{
    (void)data; (void)object; (void)width; (void)height; (void)states;
}

static void toplevel_closed(void *data, struct xdg_toplevel *object)
{
    (void)object;
    struct surface *surface = data;
    surface->closed = true;
}

static const struct xdg_toplevel_listener toplevel_listener = {
    .configure = toplevel_configured, .close = toplevel_closed,
};

static void ping(void *data, struct xdg_wm_base *shell, uint32_t serial)
{
    (void)data;
    xdg_wm_base_pong(shell, serial);
}

static const struct xdg_wm_base_listener shell_listener = { .ping = ping };

static void global(void *data, struct wl_registry *registry, uint32_t name, const char *interface,
                   uint32_t version)
{
    struct surface *surface = data;
    if (!surface->compositor && !strcmp(interface, wl_compositor_interface.name))
        surface->compositor = wl_registry_bind(registry, name, &wl_compositor_interface, 1);
    else if (!surface->shm && !strcmp(interface, wl_shm_interface.name))
        surface->shm = wl_registry_bind(registry, name, &wl_shm_interface, 1);
    else if (!surface->shell && !strcmp(interface, xdg_wm_base_interface.name))
        surface->shell = wl_registry_bind(registry, name, &xdg_wm_base_interface, 1);
    else if (!strcmp(interface, wl_output_interface.name)) {
        if (surface->output || version < OUTPUT_VERSION) {
            surface->invalid = true;
            return;
        }
        surface->output_global = name;
        surface->output = wl_registry_bind(registry, name, &wl_output_interface, OUTPUT_VERSION);
        if (!surface->output || wl_output_add_listener(surface->output, &output_listener, surface) != 0)
            surface->invalid = true;
    }
}

static void removed(void *data, struct wl_registry *registry, uint32_t name)
{
    (void)registry;
    struct surface *surface = data;
    if (surface->output && name == surface->output_global)
        surface->invalid = true;
}

static const struct wl_registry_listener registry_listener = { .global = global, .global_remove = removed };

static bool peer(struct wl_display *display, pid_t expected)
{
    struct ucred credentials;
    socklen_t size = sizeof credentials;
    return getsockopt(wl_display_get_fd(display), SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0
        && size == sizeof credentials && credentials.pid == expected
        && credentials.uid == getuid() && credentials.gid == getgid();
}

static bool buffer(struct surface *surface, uint32_t color)
{
    int fd = memfd_create("cachy-asahi-glib-frame", MFD_CLOEXEC);
    if (fd < 0)
        return false;
    if (ftruncate(fd, BYTES) < 0) {
        close(fd);
        return false;
    }
    uint32_t *pixels = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pixels == MAP_FAILED) {
        close(fd);
        return false;
    }
    for (unsigned y = 0; y < HEIGHT; ++y)
        for (unsigned x = 0; x < WIDTH; ++x)
            pixels[y * WIDTH + x] = 0xff000000u | (color ^ ((x / 12 + y / 12) & 1 ? 0x808080u : 0));
    struct wl_shm_pool *pool = wl_shm_create_pool(surface->shm, fd, BYTES);
    surface->buffer = wl_shm_pool_create_buffer(pool, 0, WIDTH, HEIGHT, STRIDE, WL_SHM_FORMAT_XRGB8888);
    wl_shm_pool_destroy(pool);
    munmap(pixels, BYTES);
    close(fd);
    return surface->buffer != NULL;
}

static bool wait_release(struct wl_display *display, const struct surface *surface)
{
    struct pollfd watches[] = {
        {.fd = wl_display_get_fd(display), .events = POLLIN},
        {.fd = STDIN_FILENO, .events = POLLIN},
    };
    for (;;) {
        if (wl_display_dispatch_pending(display) < 0 || surface->invalid || surface->closed)
            return false;
        if (wl_display_flush(display) < 0 && errno != EAGAIN)
            return false;
        int status = poll(watches, 2, 170000);
        if (status < 0 && errno == EINTR)
            continue;
        if (status < 1 || watches[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            return false;
        if (watches[0].revents & POLLIN && wl_display_dispatch(display) < 0)
            return false;
        if (watches[1].revents) {
            char input;
            return read(STDIN_FILENO, &input, 1) == 1 && input == 'R';
        }
    }
}

static bool still_mapped(const struct surface *surface)
{
    return surface->serial && surface->frame_done && surface->output_named && surface->output_mode
        && surface->output_done && surface->on_output && surface->entries == 1 && !surface->invalid && !surface->closed;
}

static bool emit(const char *phase, const char *title, const char *app_id, long expected, const struct surface *surface)
{
    int size = printf("ASAHI629_GLIB_WAYLAND_V2 %s %s %s %ld %ld %u %u %s %dx%d %u\n",
                      phase, title, app_id, (long)getpid(), expected, surface->serial, surface->time,
                      output_name, OUTPUT_WIDTH, OUTPUT_HEIGHT, surface->entries);
    return size > 0 && fflush(stdout) == 0;
}

int main(int argc, char **argv)
{
    char *end;
    if (argc != 3 || strlen(argv[1]) != 32 || strspn(argv[1], "0123456789abcdef") != 32)
        return EXIT_FAILURE;
    long expected = strtol(argv[2], &end, 10);
    if (*end || expected < 2 || expected > INT32_MAX || !getuid()
        || getuid() != geteuid() || getgid() != getegid())
        return EXIT_FAILURE;

    struct wl_display *display = wl_display_connect(NULL);
    if (!display || !peer(display, (pid_t)expected))
        return failure("private compositor peer differs");
    struct surface surface = {0};
    struct wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &registry_listener, &surface);
    if (wl_display_roundtrip(display) < 0 || !surface.compositor || !surface.shm || !surface.shell || !surface.output
        || wl_display_roundtrip(display) < 0 || !surface.output_named || !surface.output_mode
        || !surface.output_done || surface.invalid)
        return failure("exact Virtual-1 output and current 1280x800 mode are required");
    if (!buffer(&surface, (uint32_t)strtoul(argv[1] + 26, NULL, 16)))
        return failure("SHM buffer creation failed");
    xdg_wm_base_add_listener(surface.shell, &shell_listener, NULL);
    surface.window = wl_compositor_create_surface(surface.compositor);
    if (!surface.window || wl_surface_add_listener(surface.window, &window_listener, &surface) != 0)
        return failure("cannot bind the native surface events");
    struct xdg_surface *window = xdg_wm_base_get_xdg_surface(surface.shell, surface.window);
    xdg_surface_add_listener(window, &surface_listener, &surface);
    struct xdg_toplevel *toplevel = xdg_surface_get_toplevel(window);
    xdg_toplevel_add_listener(toplevel, &toplevel_listener, &surface);
    char title[sizeof("Cachy-Asahi-") + 32];
    char app_id[sizeof("asahi629-") + 32];
    snprintf(title, sizeof title, "Cachy-Asahi-%s", argv[1]);
    snprintf(app_id, sizeof app_id, "asahi629-%s", argv[1]);
    xdg_toplevel_set_title(toplevel, title);
    xdg_toplevel_set_app_id(toplevel, app_id);
    wl_surface_commit(surface.window);
    while (!still_mapped(&surface) && !surface.closed && !surface.invalid)
        if (wl_display_dispatch(display) < 0)
            return failure("Wayland disconnected before surface enter and frame");
    if (!still_mapped(&surface) || !peer(display, (pid_t)expected) || !emit("FRAME", title, app_id, expected, &surface))
        return failure("native surface or compositor changed before the frame");
    if (!wait_release(display, &surface) || wl_display_roundtrip(display) < 0 || !still_mapped(&surface)
        || !peer(display, (pid_t)expected) || !emit("CLOSE_SYNC", title, app_id, expected, &surface))
        return failure("native surface left the selected output or Wayland recheck failed");
    xdg_toplevel_destroy(toplevel);
    xdg_surface_destroy(window);
    wl_surface_destroy(surface.window);
    wl_buffer_destroy(surface.buffer);
    xdg_wm_base_destroy(surface.shell);
    wl_output_release(surface.output);
    wl_shm_destroy(surface.shm);
    wl_compositor_destroy(surface.compositor);
    wl_registry_destroy(registry);
    wl_display_flush(display);
    wl_display_disconnect(display);
    return EXIT_SUCCESS;
}
