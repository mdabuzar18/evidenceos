from PySide6.QtCore import QObject, Signal, QRunnable, Slot


class WorkerSignals(QObject):
    started = Signal()
    progress = Signal(str, int)  # message, percentage
    finished = Signal(object)    # result object
    error = Signal(str)         # error message string
    execution_event = Signal(object)


class AsyncWorker(QRunnable):
    """
    General-purpose asynchronous worker using QRunnable for thread pool execution.
    Maintains a strong reference until execution signals are delivered so PySide6
    does not garbage-collect `signals` prematurely.
    """

    _ACTIVE_WORKERS = set()

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.setAutoDelete(False)
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()
        AsyncWorker._ACTIVE_WORKERS.add(self)
        self.signals.finished.connect(self._release_worker)
        self.signals.error.connect(self._release_worker)

    def _release_worker(self, *_):
        AsyncWorker._ACTIVE_WORKERS.discard(self)

    @Slot()
    def run(self):
        self.signals.started.emit()
        try:
            result = self.fn(*self.args, **self.kwargs)
            self.signals.finished.emit(result)
        except Exception as e:
            self.signals.error.emit(str(e))
