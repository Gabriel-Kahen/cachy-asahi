// SPDX-License-Identifier: MIT
// Exercise one Qt XCB OpenGL client frame on a selected, owned XWayland display.

#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QOpenGLContext>
#include <QOpenGLFunctions>
#include <QOpenGLWindow>
#include <QRegularExpression>
#include <QSocketNotifier>
#include <QSurfaceFormat>
#include <QTimer>
#include <QtGui/qguiapplication_platform.h>
#include <QtGui/qopenglcontext_platform.h>

#include <EGL/egl.h>
#include <GL/glx.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

namespace {

constexpr auto QtVersion = "6.12.0";
constexpr uid_t OrdinaryUser = 65534;
constexpr int FrameBudgetMs = 10000;
constexpr int PresentationWindowMs = 350;
constexpr int WitnessBudgetMs = 6000;
constexpr int Red = 37, Green = 93, Blue = 151;

int fail(const char *reason)
{
    std::fprintf(stderr, "QT629_XWAYLAND_FRAME_FAILURE %s\n", reason);
    return 1;
}

bool publishMappedTitle(Display *display, WId window, const QByteArray &title)
{
    XWindowAttributes attributes{};
    if (!XGetWindowAttributes(display, window, &attributes) || attributes.map_state != IsViewable)
        return false;

    // Weston has already processed MapRequest and observes changes to this window.
    const Atom name = XInternAtom(display, "_NET_WM_NAME", False);
    const Atom utf8 = XInternAtom(display, "UTF8_STRING", False);
    if (name == None || utf8 == None)
        return false;
    XChangeProperty(display, window, name, utf8, 8, PropModeReplace,
                    reinterpret_cast<const unsigned char *>(title.constData()), int(title.size()));
    Atom actualType = None;
    int actualFormat = 0;
    unsigned long bytes = 0, remaining = 0;
    unsigned char *body = nullptr;
    const int status = XGetWindowProperty(display, window, name, 0, 16, False, utf8, &actualType,
                                          &actualFormat, &bytes, &remaining, &body);
    const bool matched = status == Success && actualType == utf8 && actualFormat == 8 && remaining == 0
        && body && bytes == static_cast<unsigned long>(title.size())
        && std::memcmp(body, title.constData(), bytes) == 0;
    if (body)
        XFree(body);
    return matched;
}

const char *currentBackend(QOpenGLContext *context, Display *x11)
{
    const auto egl = context->nativeInterface<QNativeInterface::QEGLContext>();
    const auto glx = context->nativeInterface<QNativeInterface::QGLXContext>();
    const EGLContext eglCurrent = eglGetCurrentContext();
    const GLXContext glxCurrent = glXGetCurrentContext();
    if (egl && !glx && eglCurrent != EGL_NO_CONTEXT && eglCurrent == egl->nativeContext()
        && eglGetCurrentDisplay() != EGL_NO_DISPLAY && eglGetCurrentDisplay() == egl->display()
        && eglGetCurrentSurface(EGL_DRAW) != EGL_NO_SURFACE && !glxCurrent) {
        return "EGL";
    }
    if (glx && !egl && glxCurrent && glxCurrent == glx->nativeContext()
        && glXGetCurrentDisplay() == x11 && glXGetCurrentDrawable() && eglCurrent == EGL_NO_CONTEXT) {
        return "GLX";
    }
    return nullptr;
}

class FrameWindow : public QOpenGLWindow
{
public:
    explicit FrameWindow(Display *display, bool forceEgl) : x11(display), forcedEgl(forceEgl)
    {
        QSurfaceFormat format;
        format.setRenderableType(QSurfaceFormat::OpenGL);
        format.setVersion(2, 0);
        format.setRedBufferSize(8);
        format.setGreenBufferSize(8);
        format.setBlueBufferSize(8);
        setFormat(format);
    }

    const char *failure = nullptr;
    const char *backend = nullptr;
    QByteArray renderer;
    GLubyte pixel[4] = {};
    bool painted = false;

protected:
    void paintGL() override
    {
        if (painted || failure)
            return;
        auto *gl = context();
        if (!gl || QOpenGLContext::currentContext() != gl || gl->surface() != this) {
            failure = "window_context_not_current";
            return;
        }
        backend = currentBackend(gl, x11);
        if (!backend || QByteArray(backend) != (forcedEgl ? "EGL" : "GLX")) {
            failure = "native_current_backend_mismatch";
            return;
        }
        auto *functions = gl->functions();
        const auto *graphics = functions->glGetString(GL_RENDERER);
        if (graphics)
            renderer = reinterpret_cast<const char *>(graphics);
        if (!(renderer == "softpipe" || renderer.startsWith("llvmpipe ("))) {
            failure = "mesa_software_renderer_missing";
            return;
        }
        functions->glDisable(GL_DITHER);
        functions->glDisable(GL_SCISSOR_TEST);
        functions->glClearColor(Red / 255.f, Green / 255.f, Blue / 255.f, 1.f);
        functions->glClear(GL_COLOR_BUFFER_BIT);
        functions->glReadPixels(1, 1, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, pixel);
        if (functions->glGetError() != GL_NO_ERROR
            || pixel[0] != Red || pixel[1] != Green || pixel[2] != Blue) {
            failure = "frame_pixel_mismatch";
            return;
        }
        painted = true;
    }

private:
    Display *x11;
    bool forcedEgl;
};

} // namespace

int main(int argc, char **argv)
{
    if (QByteArray(QT_VERSION_STR) != QtVersion || QByteArray(qVersion()) != QtVersion)
        return fail("qt_6_12_0_required");
    if (getuid() != OrdinaryUser || geteuid() != OrdinaryUser || getgid() != OrdinaryUser
        || getegid() != OrdinaryUser || getgroups(0, nullptr) != 0) {
        return fail("ordinary_guest_identity_required");
    }
    if (argc != 4)
        return fail("usage_frame_probe_egl_or_auto_display_nonce");
    const QByteArray mode(argv[1]), display(argv[2]), nonce(argv[3]);
    const bool forcedEgl = mode == "egl";
    const bool waitForWitness = qgetenv("QT629_WAIT_FOR_WITNESS") == "1";
    const bool integrationMatches = forcedEgl ? qgetenv("QT_XCB_GL_INTEGRATION") == "xcb_egl"
                                             : !qEnvironmentVariableIsSet("QT_XCB_GL_INTEGRATION");
    if ((!forcedEgl && mode != "auto")
        || !QRegularExpression(QStringLiteral("\\A:[0-9]{1,5}\\z")).match(QString::fromLatin1(display)).hasMatch()
        || !QRegularExpression(QStringLiteral("\\A[0-9a-f]{32}\\z")).match(QString::fromLatin1(nonce)).hasMatch()
        || display != qgetenv("DISPLAY") || qgetenv("QT_QPA_PLATFORM") != "xcb"
        || qgetenv("LIBGL_ALWAYS_SOFTWARE") != "1" || !integrationMatches
        || (!waitForWitness && qEnvironmentVariableIsSet("QT629_WAIT_FOR_WITNESS"))) {
        return fail("selected_display_or_environment_mismatch");
    }

    QGuiApplication app(argc, argv);
    const auto xcb = app.nativeInterface<QNativeInterface::QX11Application>();
    if (app.platformName() != QStringLiteral("xcb") || !xcb || !xcb->connection() || !xcb->display()
        || display != XDisplayString(xcb->display())) {
        return fail("qt_xcb_display_mismatch");
    }
    int glxMajor = 0, glxMinor = 0;
    if (!forcedEgl && !glXQueryVersion(xcb->display(), &glxMajor, &glxMinor))
        return fail("glx_not_advertised_on_auto_display");

    FrameWindow window(xcb->display(), forcedEgl);
    window.resize(96, 96);
    const QByteArray title = mode + ' ' + nonce;
    WId swappedWindow = 0;
    const auto reportFrame = [&] {
        const QJsonObject result{
            {"kind", "QT629_XWAYLAND_CLIENT_FRAME_V2"},
            {"status", "PASS_CLIENT_FRAME"},
            {"nonce", QString::fromLatin1(nonce)},
            {"qt", QtVersion},
            {"uid", int(getuid())},
            {"gid", int(getgid())},
            {"mode", QString::fromLatin1(mode)},
            {"display", QString::fromLatin1(display)},
            {"xcb_window", QString::number(swappedWindow)},
            {"backend", window.backend},
            {"renderer", QString::fromLatin1(window.renderer)},
            {"glx_server_version", !forcedEgl ? QStringLiteral("%1.%2").arg(glxMajor).arg(glxMinor) : QString()},
            {"pixel", QJsonObject{{"red", window.pixel[0]}, {"green", window.pixel[1]}, {"blue", window.pixel[2]}}},
            {"frame_swapped", true},
        };
        const auto body = QJsonDocument(result).toJson(QJsonDocument::Compact);
        return std::puts(body.constData()) >= 0 && std::fflush(stdout) == 0;
    };
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &app, [&] { app.exit(1); });
    QSocketNotifier control(QSocketNotifier::Read);
    QObject::connect(&control, &QSocketNotifier::activated, &app, [&] {
        char byte = 0;
        control.setEnabled(false);
        app.exit(read(STDIN_FILENO, &byte, 1) == 1 && byte == 'A' ? 0 : 1);
    });
    QObject::connect(&window, &QOpenGLWindow::frameSwapped, &app, [&] {
        if (swappedWindow)
            return;
        if (!window.painted || window.failure || !window.isExposed()) {
            app.exit(1);
            return;
        }
        swappedWindow = window.winId();
        if (!swappedWindow || !publishMappedTitle(xcb->display(), swappedWindow, title)) {
            window.failure = "mapped_x11_title_publication_failed";
            app.exit(1);
            return;
        }
        deadline.stop();
        if (waitForWitness) {
            if (!reportFrame()) {
                app.exit(1);
                return;
            }
            control.setSocket(STDIN_FILENO);
            control.setEnabled(true);
            deadline.start(WitnessBudgetMs);
        } else {
            QTimer::singleShot(PresentationWindowMs, &app, &QCoreApplication::quit);
        }
    });
    deadline.start(FrameBudgetMs);
    QTimer::singleShot(0, &window, [&window] { window.show(); });
    if (app.exec() != 0 || !swappedWindow)
        return fail(window.failure ? window.failure : "verified_frame_swap_missing");

    return (waitForWitness || reportFrame()) ? EXIT_SUCCESS : EXIT_FAILURE;
}
