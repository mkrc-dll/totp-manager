#include "otp_generator.h"
#include <QDateTime>
#include <QMessageAuthenticationCode>
#include <QCryptographicHash>
#include <cmath>

QString OtpGenerator::normalizeKey(const QString &input) {
    QString result;
    for (QChar ch : input) {
        if (ch.isLetterOrNumber()) {
            result.append(ch.toUpper());
        }
    }
    return result;
}

bool OtpGenerator::isValidKey(const QString &input) {
    const QString norm = normalizeKey(input);
    if (norm.length() < 16) return false;
    for (QChar ch : norm) {
        const ushort u = ch.unicode();
        if (!((u >= 'A' && u <= 'Z') || (u >= '2' && u <= '7'))) return false;
    }
    return true;
}

QByteArray OtpGenerator::fromBase32(const QString &input) {
    const QString clean = normalizeKey(input);
    QByteArray result;
    int buffer = 0, bitsLeft = 0;
    for (int i = 0; i < clean.length(); i++) {
        int ch = clean[i].toLatin1();
        int value;
        if (ch >= 'A' && ch <= 'Z') value = ch - 'A';
        else if (ch >= '2' && ch <= '7') value = 26 + ch - '2';
        else continue;
        buffer = (buffer << 5) | value;
        bitsLeft += 5;
        if (bitsLeft >= 8) {
            result.append(static_cast<char>(buffer >> (bitsLeft - 8)));
            bitsLeft -= 8;
        }
    }
    return result;
}

QString OtpGenerator::generateTOTP(const QString &secret, int length) {
    const qint64 counter = QDateTime::currentDateTime().toMSecsSinceEpoch() / 30000;
    const QByteArray key = fromBase32(secret);
    QByteArray msg(8, 0);
    qint64 c = counter;
    for (int i = 7; i >= 0; i--) {
        msg[i] = static_cast<char>(c & 0xFF);
        c >>= 8;
    }
    const QByteArray hash = QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha1);
    const int offset = hash[hash.size() - 1] & 0x0F;
    const int binary = ((hash[offset] & 0x7F) << 24) |
                       ((hash[offset + 1] & 0xFF) << 16) |
                       ((hash[offset + 2] & 0xFF) << 8) |
                       (hash[offset + 3] & 0xFF);
    const int otp = binary % static_cast<int>(std::pow(10, length));
    return QString("%1").arg(otp, length, 10, QChar('0'));
}

int OtpGenerator::remainingSeconds() {
    const qint64 sec = QDateTime::currentDateTime().toSecsSinceEpoch();
    return 30 - static_cast<int>(sec % 30);
}
