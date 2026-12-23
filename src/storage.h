#pragma once
#include <QString>
#include <QList>

struct TotpEntry {
    QString name;
    QString secret;
};

class Storage {
public:
    static QList<TotpEntry> loadAll();
    static bool save(const TotpEntry &entry);
    static bool remove(const QString &name);
};
