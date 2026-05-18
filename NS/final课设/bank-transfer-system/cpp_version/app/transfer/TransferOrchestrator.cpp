#include "app/transfer/TransferOrchestrator.h"

#include "app/security/ISecurityTransferService.h"
#include "app/security/KerberosTransferService.h"

#include <QMetaObject>
#include <QTimer>
#include <QtConcurrent/QtConcurrent>

namespace app::transfer {

TransferOrchestrator::TransferOrchestrator(QObject* parent)
    : QObject(parent)
    , m_watcher(new QFutureWatcher<int>(this))
    , m_securityService(std::make_unique<app::security::KerberosTransferService>()) {
    connect(m_watcher, &QFutureWatcher<int>::finished,
            this, &TransferOrchestrator::handleWatcherFinished);
}

bool TransferOrchestrator::isRunning() const {
    return m_running;
}

const TransferRequest& TransferOrchestrator::lastRequest() const {
    return m_request;
}

const TransferResult& TransferOrchestrator::lastResult() const {
    return m_lastResult;
}

void TransferOrchestrator::startTransfer(const TransferRequest& request) {
    if (m_running) return;

    m_request = request;
    m_lastResult = TransferResult{};
    m_state = TransferState::PreparingTransfer;
    m_running = true;
    emit stateChanged(static_cast<int>(m_state));

    TransferResult failure;
    if (!m_securityService->prepareTransfer(request, failure)) {
        finishWithFailure(failure);
        return;
    }

    m_securityService->setTraceHandler([this](const QString& text, TransferState state) {
        QMetaObject::invokeMethod(this, "appendTraceChunk",
                                  Qt::QueuedConnection, Q_ARG(QString, text));
        if (state != TransferState::Idle) {
            QMetaObject::invokeMethod(this, "activateState",
                                      Qt::QueuedConnection,
                                      Q_ARG(int, static_cast<int>(state)));
        }
    });

    auto future = QtConcurrent::run([request, this]() -> int {
        return m_securityService->executeTransfer(request);
    });

    m_watcher->setFuture(future);
}

void TransferOrchestrator::handleWatcherFinished() {
    m_securityService->setTraceHandler({});
    m_lastResult = m_securityService->collectLastResult(m_watcher->result());

    m_running = false;
    m_state = m_lastResult.success ? TransferState::Success : TransferState::Failed;
    emit stateChanged(static_cast<int>(m_state));

    // 让已排队的 trace 先冲刷到 UI，再通知结束。
    QTimer::singleShot(0, this, [this] {
        emit transferFinished();
    });
}

void TransferOrchestrator::appendTraceChunk(const QString& text) {
    emit logChunk(text);
}

void TransferOrchestrator::activateState(int state) {
    const auto nextState = static_cast<TransferState>(state);
    if (m_state == nextState) return;

    m_state = nextState;
    emit stateChanged(state);
}

void TransferOrchestrator::finishWithFailure(const TransferResult& failure) {
    m_securityService->setTraceHandler({});
    m_lastResult = failure;

    m_running = false;
    m_state = TransferState::Failed;
    emit stateChanged(static_cast<int>(m_state));
    emit transferFinished();
}

} // namespace app::transfer