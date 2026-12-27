"""The hard stop: the layers in a second process, which is ended if a query does not stop.

DuckDB does not react to the time limit while it still plans a query, and the limit does not
cover the guard's own work. A process can be ended at any moment, whatever it is doing.
"""

from __future__ import annotations

import os
import pickle
import queue
import signal
import subprocess
import sys
import threading
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

from guarded_sql_mcp.answer import Answer
from guarded_sql_mcp.engine import ran_too_long
from guarded_sql_mcp.errors import QueryFailed, Rejected, unforeseen
from guarded_sql_mcp.gateway import Columns, Layers
from guarded_sql_mcp.policy import Policy

# With -P, a file in the current folder cannot pass for a module that this process needs.
_COMMAND = (sys.executable, "-P", "-m", "guarded_sql_mcp.process")
# Seconds that a query has after the time limit to stop by itself.
GRACE = 1
# About 46 days. Some systems have timers that take no more.
_LONGEST_WAIT = 4_000_000
# What talking to a process raises when it has ended.
_GONE = (EOFError, BrokenPipeError, pickle.UnpicklingError)

PROCESS_ENDED = "the query failed because the process that ran it ended"
NOT_OPEN = "the database could not be opened again; try again later"


def _time_for_a_query(policy: Policy) -> float:
    return min(policy.limits.timeout_seconds + GRACE, _LONGEST_WAIT)


# The second process.


def _end_this_process_in(seconds: float) -> None:
    """Zero calls it off. The system keeps the time, so nothing in here can hold it up."""
    if hasattr(signal, "setitimer"):  # Windows has none.
        signal.setitimer(signal.ITIMER_REAL, seconds)


def _answer(layers: Layers, sql: str) -> Answer | Exception:
    """What goes back for one query: its answer, or the error that stands for it."""
    try:
        return layers.query(sql)
    except (Rejected, QueryFailed) as error:
        return error
    except Exception as error:
        return unforeseen(error)


def _work(questions: queue.SimpleQueue, answers: BinaryIO) -> None:
    """Open the database and say so, then answer one query after the other."""
    with suppress(BrokenPipeError), answers:
        db_path, policy = questions.get()
        try:
            layers = Layers(db_path, policy)
        except Exception as error:
            pickle.dump(error, answers)
            return
        pickle.dump(layers.columns, answers)
        while True:
            answers.flush()
            _end_this_process_in(0)
            sql = questions.get()
            # The main thread can end nothing while one long step here keeps Python busy.
            _end_this_process_in(_time_for_a_query(policy) + GRACE)
            pickle.dump(_answer(layers, sql), answers)


def main() -> None:
    """Listen to the server and end with it. Another thread does the work."""
    questions, answers = queue.SimpleQueue(), sys.stdout.buffer
    # Stdout is for answers and nothing else.
    sys.stdout = sys.stderr
    threading.Thread(target=_work, args=(questions, answers), daemon=True).start()
    try:
        while True:
            questions.put(pickle.load(sys.stdin.buffer))
    finally:
        # Nobody waits for the work any more, so it does not matter how far it is.
        os._exit(0)


# The server's side.


class _Worker:
    """One second process, from its start to its end."""

    def __init__(self) -> None:
        # It has a session of its own, so Ctrl-C in a terminal reaches the server only.
        self._process = subprocess.Popen(
            _COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True
        )
        self._is_late = False

    def is_alive(self) -> bool:
        return self._process.poll() is None

    def ask(self, question: object, seconds: float) -> object:
        """Its answer. If it raises instead, the process has ended."""
        timer = threading.Timer(seconds, self._stop_waiting)
        timer.daemon = True
        try:
            timer.start()
            pickle.dump(question, self._process.stdin)
            self._process.stdin.flush()
            answer = pickle.load(self._process.stdout)
        except _GONE as error:
            code = self.end()
            if not self._is_late:
                raise EOFError(f"the second process ended with exit code {code}") from error
        except BaseException:
            # The next question would get this answer otherwise.
            self.end()
            raise
        finally:
            timer.cancel()
            if timer.is_alive():  # It may be ending the process at this moment.
                timer.join()
        if self._is_late:
            self.end()
            raise TimeoutError
        return answer

    def _stop_waiting(self) -> None:
        self._is_late = True
        self._process.kill()

    def end(self) -> int:
        """End it now, if it has not ended yet. Returns its exit code."""
        self._process.kill()
        with suppress(BrokenPipeError):  # Part of a question may still be waiting there.
            self._process.stdin.close()
        self._process.stdout.close()
        return self._process.wait()


class StoppableLayers:
    """``Layers`` in a second process, with the same methods. The server uses these."""

    def __init__(self, db_path: Path, policy: Policy) -> None:
        self.policy = policy
        self._db_path = db_path.absolute()
        self._lock = threading.Lock()
        self._worker = self._start()

    def close(self) -> None:
        with self._lock:
            self._worker.end()

    def query(self, sql: str) -> Answer:
        """As ``Layers.query``, and a query that does not stop by itself is stopped here."""
        with self._lock:
            self._replace_if_ended()
            try:
                answer = self._worker.ask(sql, _time_for_a_query(self.policy))
            except TimeoutError as error:
                raise ran_too_long(self.policy.limits, "its process had to be ended") from error
            except EOFError as error:
                raise QueryFailed(PROCESS_ENDED, str(error)) from error
        if isinstance(answer, Exception):
            raise answer
        return answer

    def _replace_if_ended(self) -> None:
        if self._worker.is_alive():
            return
        try:
            self._worker = self._start()
        except Exception as error:
            raise QueryFailed(NOT_OPEN, str(error)) from error

    def _start(self) -> _Worker:
        """Start a second process and wait until it has opened and checked the database."""
        # A policy holds its tables in a read-only view, and that cannot be sent.
        policy = Policy(self.policy.limits, dict(self.policy.tables))
        worker = _Worker()
        answer = worker.ask((self._db_path, policy), _LONGEST_WAIT)
        if isinstance(answer, Exception):
            worker.end()
            raise answer
        self.columns: Columns = answer
        return worker


if __name__ == "__main__":
    main()
