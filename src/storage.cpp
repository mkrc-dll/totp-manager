#include "storage.h"
#include <QStandardPaths>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>

namespace {
QString filePath() {
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir().mkpath(dir);
    return dir + "/keys.json";
}

QList<TotpEntry> readAll() {
    QList<TotpEntry> result;
    QFile f(filePath());
    if (!f.open(QIODevice::ReadOnly)) return result;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    for (const QJsonValue &v : doc.array()) {
        const QJsonObject o = v.toObject();
        result.append({ o["name"].toString(), o["secret"].toString() });
    }
    return result;
}

bool writeAll(const QList<TotpEntry> &entries) {
    QJsonArray arr;
    for (const TotpEntry &e : entries) {
        QJsonObject o;
        o["name"] = e.name;
        o["secret"] = e.secret;
        arr.append(o);
    }
    QFile f(filePath());
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    f.write(QJsonDocument(arr).toJson());
    return true;
}
}

QList<TotpEntry> Storage::loadAll() {
    return readAll();
}

bool Storage::save(const TotpEntry &entry) {
    QList<TotpEntry> entries = readAll();
    for (TotpEntry &e : entries) {
        if (e.name == entry.name) {
            e.secret = entry.secret;
            return writeAll(entries);
        }
    }
    entries.append(entry);
    return writeAll(entries);
}

bool Storage::remove(const QString &name) {
    QList<TotpEntry> entries = readAll();
    entries.erase(std::remove_if(entries.begin(), entries.end(),
        [&](const TotpEntry &e) { return e.name == name; }), entries.end());
    return writeAll(entries);
}
