// SPDX-License-Identifier: MIT
#include <gdk/wayland/gdkwayland.h>
#include <glib-unix.h>
#include <gtk/gtk.h>
#include <signal.h>
#include <stdio.h>

enum { WIDTH = 384, HEIGHT = 288 };

typedef struct {
    GMainLoop *loop;
    GtkWindow *window;
    gboolean painted;
    int status;
} Session;

static void after_paint(GdkFrameClock *clock, gpointer data)
{
    Session *session = data;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(session->window));
    if (session->painted || !surface || !gdk_surface_get_mapped(surface) ||
        gdk_surface_get_width(surface) != WIDTH || gdk_surface_get_height(surface) != HEIGHT ||
        gdk_surface_get_scale_factor(surface) != 1 || gdk_frame_clock_get_frame_counter(clock) < 1)
        return;
    session->painted = TRUE;
    puts("READY wayland 384 288 1");
    fflush(stdout);
}

static gboolean finish(gpointer data)
{
    Session *session = data;
    session->status = session->painted ? 0 : 1;
    g_main_loop_quit(session->loop);
    return G_SOURCE_CONTINUE;
}

static gboolean expire(gpointer data)
{
    Session *session = data;
    g_main_loop_quit(session->loop);
    return G_SOURCE_CONTINUE;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (!gtk_init_check() || !GDK_IS_WAYLAND_DISPLAY(gdk_display_get_default())) {
        fputs("Expected a usable native Wayland GTK display\n", stderr);
        return 1;
    }

    GFile *file = g_file_new_for_path(argv[1]);
    GError *error = NULL;
    GdkTexture *texture = gdk_texture_new_from_file(file, &error);
    g_object_unref(file);
    if (!texture) {
        fprintf(stderr, "GIO/GDK refused TIFF: %s\n", error->message);
        g_error_free(error);
        return 1;
    }
    if (gdk_texture_get_width(texture) != 128 || gdk_texture_get_height(texture) != 96) {
        fputs("Unexpected TIFF dimensions\n", stderr);
        g_object_unref(texture);
        return 1;
    }

    Session session = {g_main_loop_new(NULL, FALSE), GTK_WINDOW(gtk_window_new()), FALSE, 1};
    GtkWidget *picture = gtk_picture_new_for_paintable(GDK_PAINTABLE(texture));
    g_object_unref(texture);
    gtk_picture_set_content_fit(GTK_PICTURE(picture), GTK_CONTENT_FIT_FILL);
    gtk_window_set_child(session.window, picture);
    gtk_window_set_decorated(session.window, FALSE);
    gtk_window_set_default_size(session.window, WIDTH, HEIGHT);
    gtk_window_fullscreen(session.window);
    gtk_widget_realize(GTK_WIDGET(session.window));
    GdkFrameClock *clock = gtk_widget_get_frame_clock(GTK_WIDGET(session.window));
    g_signal_connect(clock, "after-paint", G_CALLBACK(after_paint), &session);
    guint stop = g_unix_signal_add(SIGUSR1, finish, &session);
    guint deadline = g_timeout_add_seconds(38, expire, &session);
    gtk_window_present(session.window);
    g_main_loop_run(session.loop);
    g_source_remove(deadline);
    g_source_remove(stop);
    gtk_window_destroy(session.window);
    g_main_loop_unref(session.loop);
    return session.status;
}
