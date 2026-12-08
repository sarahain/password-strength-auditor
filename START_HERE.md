# Start Here

1. **Install Python (one time):** Python 3.10-3.13 from https://python.org. On Windows, tick "Add Python to PATH".
2. **Unzip** this project, for example onto the Desktop.
3. **Open a terminal in the folder:**
   - Mac: open Terminal, type `cd ` (with a space), drag the folder into the window, press Enter.
   - Windows: open the folder, click the address bar, type `cmd`, press Enter.
4. **Set up (one time):**

   Mac:
   ```
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
   Windows:
   ```
   py -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```
5. **Start the site:** `python server.py`
6. **Open http://127.0.0.1:8000** in your browser. Keep the terminal open; press Ctrl+C to stop.
7. **Use it:** type `help` at the `psa>` prompt or click a command in the Command Key on the right.

Next time: open a terminal in the folder, run the activate line from step 4, then `python server.py`.

## Rules

- Use the demo examples (`demo 1` to `demo 9`) or made-up passwords. Never type a real password.
- `cd`, `python`, and `pip` go in the terminal window, not in the website.
- The site only works on the computer running `python server.py`; everyone runs their own copy.
- Breach checks need internet. Offline, use `demo 4 --simulated`.
- Terminal-only version: `python cli.py`. Full test steps: [TESTING.md](TESTING.md).
