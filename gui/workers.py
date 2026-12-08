"""Only the main thread polls the queue and calls Tk. Closing cancels callbacks."""
import queue
import threading


class Worker:
    def __init__(self, widget):
        self.widget = widget
        self.events = queue.Queue()
        self.busy = False
        self.closed = False
        self.cancel = threading.Event()
        self.callback_id = None
        widget.bind("<Destroy>", self._destroy, add="+")

    def _destroy(self, event):
        if event.widget is self.widget:
            self.closed = True
            self.cancel.set()
            if self.callback_id:
                self.widget.after_cancel(self.callback_id)

    def report(self, stage):
        self.events.put((None, stage))

    def start(self, call, done, error, progress=None):
        if self.busy or self.closed:
            return False
        self.busy = True
        self.cancel.clear()

        def run():
            try:
                self.events.put((True, call()))
            except Exception as exc:
                self.events.put((False, exc))

        def poll():
            if self.closed:
                return
            try:
                success, result = self.events.get_nowait()
            except queue.Empty:
                self.callback_id = self.widget.after(75, poll)
                return
            self.busy = False
            self.callback_id = None
            if success is None:
                self.busy = True
                if progress:
                    progress(result)
                self.callback_id = self.widget.after(1, poll)
                return
            (done if success else error)(result)

        threading.Thread(target=run, daemon=True).start()
        self.callback_id = self.widget.after(75, poll)
        return True
