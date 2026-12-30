"""Optional visible player for the synthetic benchmark. No system input or capture."""
import tkinter as tk


def play(game, start, request):
    window = tk.Tk()
    window.title("Sledgehammer • HUD lab")
    window.configure(bg="#102030", padx=32, pady=26)
    window.resizable(False, False)
    buttons = {}
    actions = []
    values = game.initial(start)

    def label(text, size, color="#ecf4ff"):
        item = tk.Label(window, text=text, bg="#102030", fg=color, justify="left",
                        anchor="w", font=("Segoe UI", size))
        item.pack(fill="x", pady=4)
        return item

    label(f"HUD LAB    /    ROUND {start} OF 2", 11, "#76dfc6")
    label(request, 13)
    numbers = label("", 24)
    controls = tk.Frame(window, bg="#102030")
    controls.pack(pady=18)
    history = label("", 12, "#b0cce4")

    def draw():
        numbers.configure(text="\n".join(game.lines(values)))
        history.configure(text=f"{len(actions)} / 12     " + "  ".join(actions))
        for key, button in buttons.items():
            count = 3 - actions.count(key)
            button.configure(text=f"{key}   ({count})", state="normal" if count else "disabled")

    def step(key):
        if actions.count(key) >= 3:
            return
        actions.append(key)
        values[:] = game.advance(start, values, key)
        draw()
        if len(actions) == 12:
            window.after(500, window.destroy)

    for key in game.moves:
        button = tk.Button(controls, width=8, font=("Segoe UI", 14), bg="#a1f1dc",
                           command=lambda k=key: step(k))
        button.pack(side="left", padx=5)
        buttons[key] = button
    draw()
    window.mainloop()
    if len(actions) != 12:
        raise SystemExit("Stopped before completing the round.")
    return actions


def continuous(stream, idle_seconds):
    """One window across restarts. Only Tk's thread touches widgets or timers."""
    from concurrent.futures import ThreadPoolExecutor
    from time import monotonic

    root = tk.Tk()
    root.title("Sledgehammer • Continuous HUD lab")
    root.configure(bg="#102030", padx=28, pady=22)
    root.resizable(False, False)
    timer = None
    current = None
    success = False
    worker = ThreadPoolExecutor(max_workers=1)

    def label(size, color="#edf6ff", height=1):
        item = tk.Label(root, font=("Segoe UI", size), fg=color, bg="#102030",
                        height=height, anchor="w", justify="left")
        item.pack(fill="x", pady=4)
        return item

    header = label(12, "#83e6cf")
    numbers = label(22, height=3)
    result = label(12, height=2)
    prompt = label(13, "#ffda90", 2)
    bar = tk.Frame(root, bg="#102030")
    bar.pack(pady=10)
    buttons = {}
    for key in "ABCD":
        button = tk.Button(bar, width=10, bg="#a1f1dc", font=("Segoe UI", 14),
                           command=lambda k=key: step(k, "window"))
        button.pack(side="left", padx=5)
        buttons[key] = button
    status = label(11, "#b0cce4")

    def countdown(state, deadline):
        nonlocal timer
        if current is not state:
            return
        left = deadline - monotonic()
        if left <= 0:
            step(state["suggested"], "timeout")
        else:
            status.configure(text=f"Choose one button. Automatic move in {int(left)+1}s. Close to stop.")
            timer = root.after(200, countdown, state, deadline)

    def display(state):
        nonlocal current
        current = state
        header.configure(text=f"HUD LAB    /    GAME {state['variant']+1} OF 2    /    "
                              f"START {state['start']}    /    MOVE {state['move']}")
        numbers.configure(text="\n".join(state["readings"]))
        result.configure(text=state["progress"])
        prompt.configure(text=f"Suggested experiment: {state['suggested']}\n{state['reason']}")
        for key, button in buttons.items():
            button.configure(state="normal", text=f"{key}   ({state['counts'].get(key, 0)} tried)")
        countdown(state, monotonic() + idle_seconds)

    def poll(job):
        nonlocal success
        if not job.done():
            root.after(80, poll, job)
            return
        try:
            state = job.result()
        except StopIteration as stop:
            success = bool(stop.value)
            header.configure(text="COMPLETE" if success else "INCOMPLETE")
            result.configure(text="Both games passed the restart checks." if success else
                             "Some questions remain open. See findings.md.")
            prompt.configure(text="Results saved. Stop playing.")
            status.configure(text="Closing automatically.")
            root.after(2500, root.destroy)
        except Exception as exc:
            print(f"Feedback stopped: {exc}", flush=True)
            prompt.configure(text="Analysis failed. Stop playing.")
            status.configure(text="Check the terminal for details.")
            root.after(4000, root.destroy)
        else:
            display(state)

    def step(key, source):
        nonlocal current
        if current is None:
            return
        current = None
        if timer is not None:
            root.after_cancel(timer)
        for button in buttons.values():
            button.configure(state="disabled")
        status.configure(text=f"Analyzing {key} with Sledgehammer. Wait for the buttons.")
        job = worker.submit(stream.send, (key, source))
        # Even a cached result must leave the controls disabled through this click.
        root.after(100, poll, job)

    try:
        display(next(stream))
        root.mainloop()
    finally:
        worker.shutdown(wait=True)
        stream.close()
    return success
