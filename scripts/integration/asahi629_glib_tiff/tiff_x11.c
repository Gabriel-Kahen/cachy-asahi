/* SPDX-License-Identifier: MIT */
/* Bounded window witness for one nonce-named TIFF on an owned X server. */
#define _GNU_SOURCE
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <X11/Xlib-xcb.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <xcb/res.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WIDTH = 128, HEIGHT = 96, MAX_WINDOWS = 64, MAX_DEPTH = 4 };
enum { RETRY = 75, REFUSE = 1 };

static int x_error;

static int on_x_error(Display *display, XErrorEvent *event)
{
    (void)display;
    x_error = event->error_code;
    return 0;
}

static int number(const char *text, int maximum, int *output)
{
    for (const char *p = text; *p; p++)
        if (*p < '0' || *p > '9')
            return 0;
    errno = 0;
    char *end;
    long value = strtol(text, &end, 10);
    if (!*text || errno || *end || value > maximum)
        return 0;
    *output = (int)value;
    return 1;
}

static int client_pid(xcb_connection_t *connection, Window window)
{
    xcb_res_client_id_spec_t spec = {(uint32_t)window, XCB_RES_CLIENT_ID_MASK_LOCAL_CLIENT_PID};
    xcb_generic_error_t *error = NULL;
    xcb_res_query_client_ids_reply_t *reply =
        xcb_res_query_client_ids_reply(connection, xcb_res_query_client_ids(connection, 1, &spec), &error);
    int pid = -1;
    if (reply && !error && reply->num_ids == 1 && reply->length == 4) {
        const xcb_res_client_id_value_t *value = xcb_res_query_client_ids_ids_iterator(reply).data;
        if (value->spec.mask == XCB_RES_CLIENT_ID_MASK_LOCAL_CLIENT_PID &&
            xcb_res_client_id_value_value_length(value) == 1) {
            uint32_t raw = *xcb_res_client_id_value_value(value);
            if (raw && raw <= INT32_MAX)
                pid = (int)raw;
        }
    }
    free(error);
    free(reply);
    return pid;
}

static int find(Display *display, Window root, const char *title, Window *selected)
{
    struct pending { Window xid; int depth; } todo[MAX_WINDOWS] = {{root, 0}};
    unsigned count = 1, visited = 0;
    while (count) {
        struct pending item = todo[--count];
        Window top, parent, *children = NULL;
        unsigned length = 0;
        unsigned char *name = NULL;
        Atom format_type;
        int format;
        unsigned long size, remaining;
        if (XGetWindowProperty(display, item.xid, XA_WM_NAME, 0, 20, False, XA_STRING,
                               &format_type, &format, &size, &remaining, &name) == Success && name) {
            int match = format_type == XA_STRING && format == 8 && !remaining &&
                        size == strlen(title) && !memcmp(name, title, size);
            XFree(name);
            if (match) {
                if (*selected != None)
                    return 0;
                *selected = item.xid;
            }
        }
        if (++visited > MAX_WINDOWS || item.depth > MAX_DEPTH ||
            !XQueryTree(display, item.xid, &top, &parent, &children, &length))
            return 0;
        if (length > MAX_WINDOWS - count) {
            if (children)
                XFree(children);
            return 0;
        }
        for (unsigned i = 0; i < length; i++)
            todo[count++] = (struct pending){children[i], item.depth + 1};
        if (children)
            XFree(children);
    }
    return 1;
}

static int channel(unsigned long pixel, unsigned long mask)
{
    if (!mask)
        return -1;
    while (!(mask & 1)) {
        mask >>= 1;
        pixel >>= 1;
    }
    return mask == 255 ? (int)(pixel & mask) : -1;
}

/* An owned rootful X server has no WM to publish the EWMH title hint. */
static int install_title_hint(Display *display, Window root)
{
    Atom check = XInternAtom(display, "_NET_SUPPORTING_WM_CHECK", False), type;
    unsigned long count, after;
    int format;
    unsigned char *data = NULL;
    int found = XGetWindowProperty(display, root, check, 0, 1, False, AnyPropertyType,
                                   &type, &format, &count, &after, &data);
    if (data)
        XFree(data);
    if (found != Success || type != None)
        return 0;
    Window hint = XCreateSimpleWindow(display, root, 0, 0, 1, 1, 0, 0, 0);
    XChangeProperty(display, hint, check, XA_WINDOW, 32, PropModeReplace, (unsigned char *)&hint, 1);
    XChangeProperty(display, root, check, XA_WINDOW, 32, PropModeReplace, (unsigned char *)&hint, 1);
    XSetCloseDownMode(display, RetainTemporary);
    XSync(display, False);
    return !x_error;
}

static int quit_viewer(Display *display, Window root, Window window)
{
    XEvent event = {0};
    event.xkey.type = KeyPress;
    event.xkey.display = display;
    event.xkey.window = window;
    event.xkey.root = root;
    event.xkey.same_screen = True;
    event.xkey.keycode = XKeysymToKeycode(display, XK_q);
    if (!event.xkey.keycode || !XSendEvent(display, window, False, KeyPressMask, &event))
        return 0;
    XSync(display, False);
    return !x_error;
}

int main(int argc, char **argv)
{
    int display_number, server, viewer, channels[12];
    if (argc != 18 || argv[1][0] != ':' ||
        !number(argv[1] + 1, 65535, &display_number) ||
        !number(argv[2], INT32_MAX, &server) || !server ||
        !number(argv[3], INT32_MAX, &viewer) || !viewer || viewer == server ||
        strlen(argv[4]) != 32 || strspn(argv[4], "0123456789abcdef") != 32 ||
        (strcmp(argv[5], "observe") && strcmp(argv[5], "quit") && strcmp(argv[5], "prime")))
        return REFUSE;
    for (int i = 0; i < 12; i++)
        if (!number(argv[i + 6], 255, &channels[i]))
            return REFUSE;

    int status = REFUSE;
    Window window = None;
    XImage *image = NULL;
    XSetErrorHandler(on_x_error);
    Display *display = XOpenDisplay(argv[1]);
    if (!display)
        return REFUSE;
    int fd = ConnectionNumber(display);
    struct ucred peer;
    socklen_t length = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) ||
        length != sizeof(peer) || peer.pid != server ||
        peer.uid != geteuid() || peer.gid != getegid())
        goto done;
    if (ScreenCount(display) != 1)
        goto done;

    Window root = DefaultRootWindow(display);
    if (!strcmp(argv[5], "prime")) {
        status = install_title_hint(display, root) ? 0 : REFUSE;
        goto done;
    }
    char title[80];
    snprintf(title, sizeof(title), "asahi629-%s.tiff [0] 100%%", argv[4]);
    if (!find(display, root, title, &window) || x_error)
        goto done;
    if (window == None) {
        status = RETRY;
        goto done;
    }
    int owner = client_pid(XGetXCBConnection(display), window);
    if (owner != viewer) {
        fputs("XRes window PID differs\n", stderr);
        goto done;
    }

    XWindowAttributes attrs;
    if (!XGetWindowAttributes(display, window, &attrs))
        goto done;
    if (attrs.class != InputOutput ||
        attrs.width != WIDTH || attrs.height != HEIGHT || attrs.visual->class != TrueColor ||
        (attrs.visual->red_mask & attrs.visual->green_mask) ||
        (attrs.visual->red_mask & attrs.visual->blue_mask) ||
        (attrs.visual->green_mask & attrs.visual->blue_mask)) {
        fprintf(stderr, "Wrong viewer attributes class=%d width=%d height=%d visual=%d masks=%lx:%lx:%lx\n",
                attrs.class, attrs.width, attrs.height, attrs.visual->class, attrs.visual->red_mask,
                attrs.visual->green_mask, attrs.visual->blue_mask);
        goto done;
    }
    if (attrs.map_state != IsViewable) {
        status = RETRY;
        goto done;
    }
    int samples[4][5];
    for (int i = 0; i < 4; i++) {
        int x = WIDTH * (1 + 2 * (i % 2)) / 4, y = HEIGHT * (1 + 2 * (i / 2)) / 4;
        image = XGetImage(display, window, x, y, 1, 1, AllPlanes, ZPixmap);
        if (!image || x_error) {
            fprintf(stderr, "Drawable read failed: X error %d\n", x_error);
            goto done;
        }
        unsigned long pixel = XGetPixel(image, 0, 0);
        XDestroyImage(image);
        image = NULL;
        samples[i][0] = x;
        samples[i][1] = y;
        samples[i][2] = channel(pixel, attrs.visual->red_mask);
        samples[i][3] = channel(pixel, attrs.visual->green_mask);
        samples[i][4] = channel(pixel, attrs.visual->blue_mask);
        if (samples[i][2] != channels[3 * i] || samples[i][3] != channels[3 * i + 1] ||
            samples[i][4] != channels[3 * i + 2]) {
            status = RETRY;
            goto done;
        }
    }
    if (!strcmp(argv[5], "quit") && !quit_viewer(display, root, window))
        goto done;
    printf("{\"xid\":%lu,\"pid\":%d,\"viewable\":true,\"samples\":[", window, viewer);
    for (int i = 0; i < 4; i++) {
        const int *s = samples[i];
        printf("%s[%d,%d,%d,%d,%d]", i ? "," : "", s[0], s[1], s[2], s[3], s[4]);
    }
    puts("]}");
    status = 0;
done:
    if (image)
        XDestroyImage(image);
    XCloseDisplay(display);
    return status;
}
