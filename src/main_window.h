#pragma once
#include <QWidget>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QTimer>
#include <QLabel>
#include <QProgressBar>
#include "storage.h"

class MainWindow : public QWidget {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void addKey();
    void tick();

private:
    QLineEdit *m_input;
    QPushButton *m_generateBtn;
    QWidget *m_card;
    QLabel *m_codeLbl;
    QLabel *m_remainingLbl;
    QProgressBar *m_bar;
    QPushButton *m_copyBtn;
    QPushButton *m_delBtn;
    QTimer *m_timer;
    TotpEntry m_entry;
    bool m_hasEntry = false;

    void reload();
    void updateCard();
    void makeCard();
    void copyOtp();
    void showToast(const QString &text);
};
