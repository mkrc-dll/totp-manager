#pragma once
#include <QString>
#include <QByteArray>

class OtpGenerator {
public:
    static QString normalizeKey(const QString &input);
    static bool isValidKey(const QString &input);
    static QByteArray fromBase32(const QString &input);
    static QString generateTOTP(const QString &secret, int length = 6);
    static int remainingSeconds();
};
