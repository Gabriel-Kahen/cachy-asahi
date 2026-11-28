// SPDX-License-Identifier: MIT
// The observer reads actual focus after this fixture deliberately moves it.
#include <QApplication>
#include <QDialog>
#include <QPushButton>
#include <QRegularExpression>
#include <QSocketNotifier>
#include <QTimer>
#include <QVBoxLayout>

#include <cstdio>
#include <cstring>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2 || std::strcmp(qVersion(), "6.12.0") != 0) {
        std::fputs("Expected installed Qt 6.12.0 and one probe token\n", stderr);
        return 2;
    }
    const QString token = QString::fromLatin1(argv[1]);
    if (!QRegularExpression(QStringLiteral("\\A[0-9a-f]{32}\\z")).match(token).hasMatch())
        return 2;

    QApplication app(argc, argv);
    if (QApplication::platformName() != QStringLiteral("wayland"))
        return 2;

    QDialog dialog;
    const QString title = QStringLiteral("Qt bridge ") + token;
    dialog.setWindowTitle(title);
    dialog.setAccessibleName(title);
    QVBoxLayout layout(&dialog);
    QPushButton initial(QStringLiteral("Initial"), &dialog);
    QPushButton target(QStringLiteral("Target"), &dialog);
    for (QPushButton *button : {&initial, &target}) {
        button->setAccessibleName(button->text() + QLatin1Char(' ') + token);
        button->setFocusPolicy(Qt::StrongFocus);
        button->setAutoDefault(false);
        layout.addWidget(button);
    }

    dialog.show();
    initial.setFocus(Qt::OtherFocusReason);
    bool moved = false;
    QSocketNotifier input(STDIN_FILENO, QSocketNotifier::Read);
    QObject::connect(&input, &QSocketNotifier::activated, &app, [&] {
        char instruction = '\0';
        if (read(STDIN_FILENO, &instruction, 1) != 1 || !dialog.isActiveWindow()) {
            app.exit(2);
        } else if (instruction == 'T' && !moved && initial.hasFocus()) {
            target.setFocus(Qt::OtherFocusReason);
            moved = true;
        } else if (instruction == 'Q' && moved && target.hasFocus()) {
            app.exit(0);
        } else {
            app.exit(2);
        }
    });
    QTimer::singleShot(35000, &app, [&] { app.exit(2); });
    return app.exec();
}
