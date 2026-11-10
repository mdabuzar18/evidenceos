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
    """
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        self.signals.started.emit()
        try:
            result = self.fn(*self.args, **self.kwargs)
            self.signals.finished.emit(result)
        except Exception as e:
            self.signals.error.emit(str(e))
