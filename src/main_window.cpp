#include "main_window.h"
#include "otp_generator.h"
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QClipboard>
#include <QApplication>
#include <QMessageBox>
#include <QFrame>
#include <QIcon>
#include <QPixmap>
#include <QPainter>
#include <QGraphicsOpacityEffect>
#include <QPropertyAnimation>
#include <QSequentialAnimationGroup>
#include <QPauseAnimation>

MainWindow::MainWindow(QWidget *parent) : QWidget(parent) {
    setWindowTitle("TOTP Manager");
    setFixedWidth(420);
    resize(420, 260);
    setStyleSheet(
        "QWidget { background: #1e1e1e; color: #e0e0e0; }"
        "QLineEdit { background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 8px 12px; color: #fff; font-size: 14px; }"
        "QPushButton { background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 8px 14px; color: #fff; font-size: 13px; }"
        "QPushButton:hover { background: #333; }"
    );

    m_input = new QLineEdit(this);
    m_input->setPlaceholderText("Вставьте ключ настройки Aspia");
    m_generateBtn = new QPushButton("Сгенерировать код ответа", this);

    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(14, 14, 14, 14);
    mainLayout->setSpacing(10);
    mainLayout->addWidget(m_input);
    mainLayout->addWidget(m_generateBtn);

    connect(m_generateBtn, &QPushButton::clicked, this, &MainWindow::addKey);
    connect(m_input, &QLineEdit::returnPressed, this, &MainWindow::addKey);

    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &MainWindow::tick);
    m_timer->start(1000);

    reload();
}

void MainWindow::reload() {
    const auto entries = Storage::loadAll();
    if (!entries.isEmpty()) {
        m_entry = entries.first();
        m_hasEntry = true;
    } else {
        m_hasEntry = false;
    }
    makeCard();
    updateCard();
}

void MainWindow::makeCard() {
    if (m_card) {
        m_card->deleteLater();
        m_card = nullptr;
    }
    if (!m_hasEntry) {
        setFixedHeight(110);
        return;
    }

    m_card = new QFrame(this);
    m_card->setStyleSheet(
        "QFrame { background: #252525; border: 1px solid #3a3a3a; border-radius: 12px; }"
        "QLabel { border: none; background: transparent; }"
    );

    m_codeLbl = new QLabel(m_card);
    m_codeLbl->setStyleSheet("color: #ffffff; font-size: 28px; font-weight: bold; letter-spacing: 2px;");

    m_copyBtn = new QPushButton("Скопировать", m_card);
    m_delBtn = new QPushButton(m_card);
    m_delBtn->setIcon(QIcon(QPixmap::fromImage([]{
        QImage img(16, 16, QImage::Format_ARGB32);
        img.fill(Qt::transparent);
        QPainter p(&img);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(QPen(QColor("#e0e0e0"), 1.5));
        p.drawLine(3, 4, 13, 4);
        p.drawLine(6, 2, 10, 2);
        p.drawLine(4, 5, 5, 14);
        p.drawLine(12, 5, 11, 14);
        p.drawLine(5, 14, 11, 14);
        p.drawLine(7, 7, 7, 12);
        p.drawLine(9, 7, 9, 12);
        p.end();
        return img;
    }())));
    m_delBtn->setIconSize(QSize(16, 16));
    m_delBtn->setFixedSize(32, 32);
    m_delBtn->setStyleSheet("QPushButton { background: transparent; border: none; } QPushButton:hover { background: #3a3a3a; border-radius: 6px; }");

    m_bar = new QProgressBar(m_card);
    m_bar->setRange(0, 30);
    m_bar->setTextVisible(false);
    m_bar->setFixedHeight(6);
    m_bar->setStyleSheet(
        "QProgressBar { background: #2a2a2a; border-radius: 3px; }"
        "QProgressBar::chunk { background: #e05a5a; border-radius: 3px; }"
    );

    m_remainingLbl = new QLabel(m_card);
    m_remainingLbl->setStyleSheet("color: #9e9e9e; font-size: 12px;");

    auto *topRow = new QHBoxLayout;
    topRow->addWidget(m_codeLbl);
    topRow->addStretch();
    topRow->addWidget(m_copyBtn);
    topRow->addWidget(m_delBtn);

    auto *lay = new QVBoxLayout(m_card);
    lay->setContentsMargins(16, 12, 12, 12);
    lay->addLayout(topRow);
    lay->addWidget(m_bar);
    lay->addWidget(m_remainingLbl);

    auto *mainLayout = qobject_cast<QVBoxLayout*>(layout());
    mainLayout->addWidget(m_card);

    connect(m_copyBtn, &QPushButton::clicked, this, &MainWindow::copyOtp);
    connect(m_delBtn, &QPushButton::clicked, this, [this]() {
        if (m_hasEntry) {
            Storage::remove(m_entry.name);
            reload();
        }
    });

    setFixedHeight(260);
}

void MainWindow::addKey() {
    const QString raw = m_input->text();
    if (!OtpGenerator::isValidKey(raw)) {
        QMessageBox::warning(this, "Ошибка", "Неверный формат ключа Base32");
        return;
    }
    const QString secret = OtpGenerator::normalizeKey(raw);
    const QString name = "Ключ 1";

    // удалить старую запись, если есть
    const auto old = Storage::loadAll();
    for (const auto &e : old) Storage::remove(e.name);

    TotpEntry e{ name, secret };
    if (!Storage::save(e)) {
        QMessageBox::warning(this, "Ошибка", "Не удалось сохранить ключ");
        return;
    }
    m_input->clear();
    reload();
}

void MainWindow::tick() {
    updateCard();
}

void MainWindow::updateCard() {
    if (!m_hasEntry || !m_card) return;
    const int rem = OtpGenerator::remainingSeconds();
    const QString otp = OtpGenerator::generateTOTP(m_entry.secret);
    m_codeLbl->setText(otp.left(3) + " " + otp.mid(3));
    m_bar->setValue(rem);
    m_remainingLbl->setText(QString("Код будет действителен еще: %1 сек.").arg(rem));
    m_card->setProperty("otp", otp);
}

void MainWindow::copyOtp() {
    if (!m_hasEntry) return;
    const QString otp = OtpGenerator::generateTOTP(m_entry.secret);
    QApplication::clipboard()->setText(otp);
    showToast("Скопировано");
}

void MainWindow::showToast(const QString &text) {
    auto *toast = new QLabel(text, this);
    toast->setStyleSheet(
        "QLabel { background: #2e7d32; color: white; padding: 6px 14px; "
        "border-radius: 14px; font-size: 13px; font-weight: 600; }"
    );
    toast->setAlignment(Qt::AlignCenter);
    toast->adjustSize();
    toast->move((width() - toast->width()) / 2, 6);
    toast->show();
    toast->raise();

    auto *effect = new QGraphicsOpacityEffect(toast);
    toast->setGraphicsEffect(effect);

    auto *fadeIn = new QPropertyAnimation(effect, "opacity");
    fadeIn->setDuration(150);
    fadeIn->setStartValue(0.0);
    fadeIn->setEndValue(1.0);

    auto *pause = new QPauseAnimation(800);

    auto *fadeOut = new QPropertyAnimation(effect, "opacity");
    fadeOut->setDuration(250);
    fadeOut->setStartValue(1.0);
    fadeOut->setEndValue(0.0);

    auto *group = new QSequentialAnimationGroup(toast);
    group->addAnimation(fadeIn);
    group->addAnimation(pause);
    group->addAnimation(fadeOut);
    connect(group, &QSequentialAnimationGroup::finished, toast, &QLabel::deleteLater);
    group->start(QAbstractAnimation::DeleteWhenStopped);
}
