#include <QPauseAnimation>
#include "main_window.h"
#include "otp_generator.h"
#include <QPushButton>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QClipboard>
#include <QApplication>
#include <QMessageBox>
#include <QFrame>
#include <QEvent>
#include <QGraphicsOpacityEffect>
#include <QPropertyAnimation>
#include <QSequentialAnimationGroup>
#include <QIcon>
#include <QPixmap>
#include <QPainter>

MainWindow::MainWindow(QWidget *parent) : QWidget(parent) {
    setWindowTitle("TOTP Manager");
    setMinimumWidth(380);
    setMaximumWidth(520);
    resize(400, 180);
    setStyleSheet(
        "QWidget { background: #1e1e1e; color: #e0e0e0; }"
        "QLineEdit { background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 8px; color: #fff; }"
        "QPushButton { background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 8px 14px; color: #fff; }"
        "QPushButton:hover { background: #333; }"
    );

    auto *top = new QHBoxLayout;
    m_input = new QLineEdit(this);
    m_input->setPlaceholderText("Вставьте ключ настройки");
    auto *addBtn = new QPushButton("+", this);
    addBtn->setFixedWidth(40);
    top->addWidget(m_input);
    top->addWidget(addBtn);

    m_listContainer = new QWidget(this);
    m_listLayout = new QVBoxLayout(m_listContainer);
    m_listLayout->setAlignment(Qt::AlignTop);
    m_listLayout->setSpacing(10);
    m_listLayout->setContentsMargins(0, 0, 0, 0);

    auto *scroll = new QScrollArea(this);
    scroll->setWidget(m_listContainer);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(12, 12, 12, 12);
    mainLayout->addLayout(top);
    mainLayout->addWidget(scroll);

    connect(addBtn, &QPushButton::clicked, this, &MainWindow::addKey);
    connect(m_input, &QLineEdit::returnPressed, this, &MainWindow::addKey);

    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &MainWindow::tick);
    m_timer->start(1000);

    reload();
}

void MainWindow::reload() {
    m_entries = Storage::loadAll();
    rebuildCards();
}

void MainWindow::addKey() {
    const QString raw = m_input->text();
    if (!OtpGenerator::isValidKey(raw)) {
        QMessageBox::warning(this, "Ошибка", "Неверный формат ключа Base32");
        return;
    }
    const QString secret = OtpGenerator::normalizeKey(raw);
    const QString name = QString("Ключ %1").arg(m_entries.size() + 1);

    TotpEntry e{ name, secret };
    if (!Storage::save(e)) {
        QMessageBox::warning(this, "Ошибка", "Не удалось сохранить ключ");
        return;
    }
    m_input->clear();
    reload();
}

void MainWindow::tick() {
    updateCards();
}

void MainWindow::updateCards() {
    for (int i = 0; i < m_cards.size() && i < m_entries.size(); i++) {
        const TotpEntry &entry = m_entries[i];
        CardWidgets &cw = m_cards[i];
        const QString otp = OtpGenerator::generateTOTP(entry.secret);
        const QString pretty = otp.left(3) + " " + otp.mid(3);
        cw.codeLbl->setText(pretty);
        cw.bar->setValue(OtpGenerator::remainingSeconds());
        cw.card->setProperty("otp", otp);
    }
}

static QIcon trashIcon() {
    // Рисуем простую иконку корзины 16x16 через QPainter, чтобы не зависеть от шрифтов
    QPixmap pm(16, 16);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(QColor("#e0e0e0"), 1.5));
    // крышка
    p.drawLine(3, 4, 13, 4);
    // ручка
    p.drawLine(6, 2, 10, 2);
    // корпус
    p.drawLine(4, 5, 5, 14);
    p.drawLine(12, 5, 11, 14);
    p.drawLine(5, 14, 11, 14);
    // полоски
    p.drawLine(7, 7, 7, 12);
    p.drawLine(9, 7, 9, 12);
    p.end();
    return QIcon(pm);
}

QWidget *MainWindow::makeCard(const TotpEntry &entry, CardWidgets &out) {
    auto *card = new QFrame(this);
    card->setStyleSheet(
        "QFrame { background: #252525; border: 1px solid #3a3a3a; border-radius: 12px; }"
        "QLabel { border: none; background: transparent; }"
    );

    auto *nameLbl = new QLabel(entry.name, card);
    nameLbl->setStyleSheet("color: #9e9e9e; font-size: 12px;");

    const QString otp = OtpGenerator::generateTOTP(entry.secret);
    const QString pretty = otp.left(3) + " " + otp.mid(3);
    auto *codeLbl = new QLabel(pretty, card);
    codeLbl->setStyleSheet("color: #ffffff; font-size: 28px; font-weight: bold; letter-spacing: 2px;");

    auto *delBtn = new QPushButton(card);
    delBtn->setIcon(trashIcon());
    delBtn->setIconSize(QSize(16, 16));
    delBtn->setFixedSize(32, 32);
    delBtn->setStyleSheet("QPushButton { background: transparent; border: none; } QPushButton:hover { background: #3a3a3a; border-radius: 6px; }");
    delBtn->setCursor(Qt::PointingHandCursor);

    auto *bar = new QProgressBar(card);
    bar->setRange(0, 30);
    bar->setValue(OtpGenerator::remainingSeconds());
    bar->setTextVisible(false);
    bar->setFixedHeight(4);
    bar->setStyleSheet(
        "QProgressBar { background: #2a2a2a; border-radius: 2px; }"
        "QProgressBar::chunk { background: #e05a5a; border-radius: 2px; }"
    );

    auto *topRow = new QHBoxLayout;
    topRow->addWidget(nameLbl);
    topRow->addStretch();
    topRow->addWidget(delBtn);

    auto *lay = new QVBoxLayout(card);
    lay->setContentsMargins(14, 10, 10, 10);
    lay->addLayout(topRow);
    lay->addWidget(codeLbl);
    lay->addWidget(bar);

    connect(delBtn, &QPushButton::clicked, this, [this, entry]() {
        Storage::remove(entry.name);
        reload();
    });

    card->setCursor(Qt::PointingHandCursor);
    card->setProperty("otp", otp);
    card->installEventFilter(this);

    out.card = card;
    out.codeLbl = codeLbl;
    out.bar = bar;
    return card;
}

void MainWindow::rebuildCards() {
    while (QLayoutItem *item = m_listLayout->takeAt(0)) {
        if (QWidget *w = item->widget()) w->deleteLater();
        delete item;
    }
    m_cards.clear();
    for (const TotpEntry &e : m_entries) {
        CardWidgets cw{};
        QWidget *card = makeCard(e, cw);
        m_listLayout->addWidget(card);
        m_cards.append(cw);
    }
    updateCards();

    // Подгоняем высоту окна под содержимое
    const int cardCount = m_entries.size();
    const int contentHeight = 60 + cardCount * 110;
    const int targetH = qBound(160, contentHeight, 500);
    resize(width(), targetH);
}

void MainWindow::animateCard(QWidget *card) {
    auto *effect = new QGraphicsOpacityEffect(card);
    card->setGraphicsEffect(effect);

    auto *anim = new QPropertyAnimation(effect, "opacity", card);
    anim->setDuration(180);
    anim->setKeyValueAt(0.0, 1.0);
    anim->setKeyValueAt(0.3, 0.7);
    anim->setKeyValueAt(1.0, 1.0);
    connect(anim, &QPropertyAnimation::finished, card, [card]() {
        card->setGraphicsEffect(nullptr);
    });
    anim->start(QAbstractAnimation::DeleteWhenStopped);
}

void MainWindow::showToast(const QString &text) {
    auto *toast = new QLabel(text, this);
    toast->setStyleSheet(
        "QLabel { background: #2e7d32; color: white; padding: 6px 14px; "
        "border-radius: 14px; font-size: 13px; font-weight: 600; }"
    );
    toast->setAlignment(Qt::AlignCenter);
    toast->adjustSize();

    const int x = (width() - toast->width()) / 2;
    const int y = 8;
    toast->move(x, y);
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

bool MainWindow::eventFilter(QObject *obj, QEvent *event) {
    if (event->type() == QEvent::MouseButtonRelease) {
        QWidget *w = qobject_cast<QWidget*>(obj);
        if (w && w->property("otp").isValid()) {
            QApplication::clipboard()->setText(w->property("otp").toString());
            animateCard(w);
            showToast("Скопировано");
            return true;
        }
    }
    return QWidget::eventFilter(obj, event);
}
