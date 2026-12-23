#pragma once
#include <QWidget>
#include <QLineEdit>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QTimer>
#include <QLabel>
#include <QProgressBar>
#include "storage.h"

struct CardWidgets {
    QWidget *card;
    QLabel *codeLbl;
    QProgressBar *bar;
};

class MainWindow : public QWidget {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private slots:
    void addKey();
    void tick();

private:
    QLineEdit *m_input;
    QWidget *m_listContainer;
    QVBoxLayout *m_listLayout;
    QTimer *m_timer;
    QList<TotpEntry> m_entries;
    QList<CardWidgets> m_cards;

    void reload();
    void rebuildCards();
    void updateCards();
    QWidget *makeCard(const TotpEntry &entry, CardWidgets &out);
    void showToast(const QString &text);
    void animateCard(QWidget *card);
};
