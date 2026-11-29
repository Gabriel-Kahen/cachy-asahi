/* SPDX-License-Identifier: MIT */
/* Give the owned headless Weston compositor one virtual keyboard seat. */
#include <stdlib.h>

#include <libweston/libweston.h>
#include <weston/weston.h>

/* Exported by the pinned libweston 15.0.1. These are internal APIs. */
void weston_seat_init(struct weston_seat *, struct weston_compositor *, const char *);
void weston_seat_release(struct weston_seat *);
int weston_seat_init_keyboard(struct weston_seat *, struct xkb_keymap *);

struct keyboard_fixture {
    struct weston_seat seat;
    struct wl_listener destroy;
};

static void release_keyboard(struct wl_listener *listener, void *data)
{
    struct keyboard_fixture *fixture = wl_container_of(listener, fixture, destroy);
    (void)data;
    wl_list_remove(&listener->link);
    weston_seat_release(&fixture->seat);
    free(fixture);
}

WL_EXPORT int wet_module_init(struct weston_compositor *compositor, int *argc, char *argv[])
{
    (void)argc;
    (void)argv;
    if (!wl_list_empty(&compositor->seat_list))
        return -1;
    struct keyboard_fixture *fixture = calloc(1, sizeof(*fixture));
    if (!fixture)
        return -1;
    weston_seat_init(&fixture->seat, compositor, "qt629-keyboard");
    if (weston_seat_init_keyboard(&fixture->seat, NULL) < 0) {
        weston_seat_release(&fixture->seat);
        free(fixture);
        return -1;
    }
    fixture->destroy.notify = release_keyboard;
    wl_signal_add(&compositor->destroy_signal, &fixture->destroy);
    return 0;
}
