/* SPDX-License-Identifier: MIT */
/* Exact post-frame release and observation sync for the native-only route. */
#include <sys/ioctl.h>
#include <time.h>

static bool still_mapped(const struct surface *surface);

enum poll_step { KEEP_READING, RELEASED, EXPIRED, IO_FAILED };

static void progress(const char *stage)
{
    fprintf(stderr, "ASAHI629_WAYLAND_PROGRESS_V1 %s\n", stage);
    fflush(stderr);
}

static uint64_t clock_ms(void)
{
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) < 0)
        return 0;
    return (uint64_t)stamp.tv_sec * 1000 + stamp.tv_nsec / 1000000;
}

static enum poll_step pump(struct wl_display *display, uint64_t deadline, bool observe_release, bool *sync_flushed)
{
    uint64_t now = clock_ms();
    if (!now || now >= deadline)
        return EXPIRED;
    if (wl_display_prepare_read(display) != 0)
        return KEEP_READING;

    int sent = wl_display_flush(display);
    if (sent < 0 && errno != EAGAIN) {
        wl_display_cancel_read(display);
        return IO_FAILED;
    }
    if (sent >= 0 && sync_flushed && !*sync_flushed) {
        *sync_flushed = true;
        progress("sync_flushed");
    }
    struct pollfd watches[] = {
        {.fd = wl_display_get_fd(display), .events = POLLIN | (sent < 0 ? POLLOUT : 0)},
        {.fd = observe_release ? STDIN_FILENO : -1, .events = POLLIN},
    };
    int ready = poll(watches, 2, (int)(deadline - now));
    if (ready <= 0) {
        int reason = errno;
        wl_display_cancel_read(display);
        return ready == 0 ? EXPIRED : reason == EINTR ? KEEP_READING : IO_FAILED;
    }
    if (watches[1].revents) {
        wl_display_cancel_read(display);
        char byte;
        return read(STDIN_FILENO, &byte, 1) == 1 && byte == 'R' ? RELEASED : IO_FAILED;
    }
    if (watches[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
        wl_display_cancel_read(display);
        return IO_FAILED;
    }
    if (watches[0].revents & POLLIN)
        return wl_display_read_events(display) == 0 ? KEEP_READING : IO_FAILED;
    wl_display_cancel_read(display);
    return KEEP_READING;
}

static bool wait_release(struct wl_display *display, const struct surface *surface)
{
    uint64_t started = clock_ms();
    if (!started)
        return false;
    progress("release_ready");
    for (;;) {
        if (wl_display_dispatch_pending(display) < 0 || !still_mapped(surface))
            return false;
        enum poll_step step = pump(display, started + 170000, true, NULL);
        if (step == RELEASED) {
            progress("release_received");
            return true;
        }
        if (step != KEEP_READING)
            return false;
    }
}

static void synchronized(void *data, struct wl_callback *callback, uint32_t serial)
{
    (void)callback; (void)serial;
    *(bool *)data = true;
}

static const struct wl_callback_listener sync_listener = { .done = synchronized };

static int socket_queue(struct wl_display *display, unsigned long request)
{
    int count;
    return ioctl(wl_display_get_fd(display), request, &count) == 0 ? count : -1;
}

static void sync_hold(struct wl_display *display, struct wl_callback *callback)
{
    uint32_t id = wl_proxy_get_id((struct wl_proxy *)callback);
    int send_queue = socket_queue(display, TIOCOUTQ);
    int read_queue = socket_queue(display, FIONREAD);
    fprintf(stderr, "ASAHI629_WAYLAND_SYNC_HOLD callback=%u send_queue=%d read_queue=%d\n",
            id, send_queue, read_queue);
    fflush(stderr);
}

static bool sync_observation(struct wl_display *display, const struct surface *surface)
{
    uint64_t started = clock_ms();
    if (!started)
        return false;
    bool complete = false, flushed = false, accepted = false;
    struct wl_callback *callback = wl_display_sync(display);
    if (!callback)
        return false;
    if (wl_callback_add_listener(callback, &sync_listener, &complete) != 0) {
        wl_callback_destroy(callback);
        return false;
    }
    progress("sync_queued");
    while (wl_display_dispatch_pending(display) >= 0 && still_mapped(surface)) {
        uint64_t now = clock_ms();
        if (complete && flushed && now && now <= started + 6000) {
            accepted = true;
            progress("sync_acknowledged");
            break;
        }
        enum poll_step step = pump(display, started + 6000, false, &flushed);
        if (step != KEEP_READING) {
            if (step == EXPIRED) {
                progress("sync_deadline");
                sync_hold(display, callback);
            }
            break;
        }
    }
    wl_callback_destroy(callback);
    return accepted;
}
