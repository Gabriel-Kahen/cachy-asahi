// SPDX-License-Identifier: MIT

#include <QApplication>
#include <QPainter>
#include <QPrinter>
#include <QPrinterInfo>
#include <QRegularExpression>

#include <cstdio>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr char server[] = "/run/qt629-cups/cups.sock";
constexpr char serverDirectory[] = "/run/qt629-cups";
constexpr char queue[] = "qt629-private";

bool ordinaryUser()
{
    return getuid() == 65534 && geteuid() == 65534 && getgid() == 65534
        && getegid() == 65534 && getgroups(0, nullptr) == 0;
}

bool privateSocket()
{
    struct stat directory = {};
    struct stat metadata = {};
    return qgetenv("CUPS_SERVER") == server
        && lstat(serverDirectory, &directory) == 0 && S_ISDIR(directory.st_mode)
        && directory.st_uid == 0 && !(directory.st_mode & 0022)
        && lstat(server, &metadata) == 0 && S_ISSOCK(metadata.st_mode) && metadata.st_uid == 0;
}

int fail(const char *reason)
{
    std::fprintf(stderr, "QT629_PRINT_FAILURE %s\n", reason);
    return 1;
}

} // namespace

int main(int argc, char **argv)
{
    if (!ordinaryUser() || argc != 2)
        return fail("wrong_user_or_arguments");
    const QString job = QString::fromLatin1(argv[1]);
    const QRegularExpression jobPattern(QStringLiteral("\\Aqt629-[0-9a-f]{32}-(vendor|replacement|restoration)\\z"));
    if (!jobPattern.match(job).hasMatch() || !privateSocket())
        return fail("invalid_job_or_private_socket");

    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (QByteArray(qVersion()) != "6.12.0" || app.platformName() != QStringLiteral("offscreen"))
        return fail("wrong_qt_version_or_platform");

    const QPrinterInfo info = QPrinterInfo::printerInfo(QString::fromLatin1(queue));
    if (info.isNull() || info.printerName() != QString::fromLatin1(queue))
        return fail("private_queue_missing");
    QPrinter printer(info);
    if (!printer.isValid() || printer.outputFormat() != QPrinter::NativeFormat
        || !printer.outputFileName().isEmpty() || printer.printerName() != info.printerName())
        return fail("wrong_native_print_device");
    printer.setDocName(job);

    QPainter painter;
    if (!painter.begin(&printer))
        return fail("printer_paint_device_unavailable");
    painter.drawText(QPoint(20, 40), job);
    painter.fillRect(QRect(20, 52, 96, 24), QColor(37, 93, 151));
    if (!painter.end() || printer.printerState() == QPrinter::Error
        || printer.printerState() == QPrinter::Aborted)
        return fail("native_print_painting_failed");

    std::printf("QT629_PRINT_PAINTED %s\n", qPrintable(job));
    return 0;
}
