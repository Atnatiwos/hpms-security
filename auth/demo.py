"""Tkinter patient-portal demonstration of authentication and authorization."""

# tkinter creates the desktop window and ttk supplies styled widgets.
import tkinter as tk
from tkinter import ttk

import pyotp

from auth.auth import USERS, admin_update_record, login, secure_decode
from auth.idor import secure_get_record, vulnerable_get_record
from crypto.password_hash import hash_password


def run_security_walkthrough():
    """Create a demo session and collect security-check results."""
    # Use one patient account and an intentionally valid sample password.
    username = "patient1"
    password = "PatientPass123!"
    # Hash the password and replace the demo account's initially empty hash.
    USERS[username]["password_hash"] = hash_password(password)
    # Generate a current TOTP code from the account's shared demo secret.
    totp_code = pyotp.TOTP(USERS[username]["totp_secret"]).now()

    # Login requires both the password and the current TOTP code.
    session = login(username, password, totp_code)
    if session is None:
        raise RuntimeError("Demo sign-in failed; no patient session was created.")

    # Decode the JWT and confirm the selected patient is the session subject.
    claims = secure_decode(session["access_token"])
    # Perform own-record, cross-record, and role-check demonstrations.
    own_record = secure_get_record("P-10042", username)
    exposed_record = vulnerable_get_record("P-10043")
    protected_result = secure_get_record("P-10043", username)
    admin_result = admin_update_record({"role": claims["role"]}, "P-10042")

    return [
        (
            "Patient sign-in and multi-factor verification",
            "Verified" if claims["sub"] == username else "Failed",
            "The patient account completed sign-in and received a secure session.",
            claims["sub"] == username,
        ),
        (
            "Access to the patient's own record",
            "Allowed" if "error" not in own_record else "Denied",
            "Patients should be able to access their own health information.",
            "error" not in own_record,
        ),
        (
            "Unprotected cross-patient record request",
            "Exposure demonstrated" if "error" not in exposed_record else "No exposure",
            "The intentionally vulnerable example can expose another patient's record.",
            "error" in exposed_record,
        ),
        (
            "Protected cross-patient record request",
            "Blocked" if protected_result.get("error") == "Forbidden" else "Not blocked",
            "The protected endpoint prevents access to another patient's information.",
            protected_result.get("error") == "Forbidden",
        ),
        (
            "Patient attempting a clinical record update",
            "Blocked" if admin_result[1] == 403 else "Not blocked",
            "Only authorized clinical staff should update patient records.",
            admin_result[1] == 403,
        ),
    ]


def main():
    """Build and display the Tkinter security walkthrough window."""
    # root is the top-level window containing the complete application.
    root = tk.Tk()
    root.title("HPMS | Patient Portal Security")
    root.geometry("780x640")
    root.minsize(680, 540)
    root.configure(background="#F3F6F8")

    style = ttk.Style(root)
    style.configure("Page.TFrame", background="#F3F6F8")
    style.configure("Header.TFrame", background="#12324A")
    style.configure(
        "Title.TLabel",
        background="#12324A",
        foreground="#FFFFFF",
        font=("Segoe UI", 20, "bold"),
    )
    style.configure(
        "Subtitle.TLabel",
        background="#12324A",
        foreground="#D8E6EF",
        font=("Segoe UI", 10),
    )
    style.configure("Section.TLabel", background="#F3F6F8", foreground="#12324A")
    style.configure("Run.TButton", font=("Segoe UI", 10, "bold"), padding=(16, 9))

    page = ttk.Frame(root, style="Page.TFrame", padding=24)
    page.pack(fill="both", expand=True)

    header = ttk.Frame(page, style="Header.TFrame", padding=(22, 20))
    header.pack(fill="x")
    ttk.Label(
        header,
        text="Hospital Patient Management System",
        style="Title.TLabel",
    ).pack(anchor="w")
    ttk.Label(
        header,
        text="Patient portal security walkthrough",
        style="Subtitle.TLabel",
    ).pack(anchor="w", pady=(5, 0))

    ttk.Label(
        page,
        text=(
            "Explore how sign-in, patient privacy, and staff permissions work "
            "in this simulated HPMS."
        ),
        style="Section.TLabel",
        font=("Segoe UI", 10),
        wraplength=700,
        justify="left",
    ).pack(anchor="w", pady=(20, 14))

    results_frame = ttk.LabelFrame(
        page,
        text="Security checks",
        padding=14,
    )
    results_frame.pack(fill="both", expand=True)

    output = tk.Text(
        results_frame,
        height=15,
        wrap="word",
        borderwidth=0,
        padx=12,
        pady=12,
        background="#FFFFFF",
        foreground="#243746",
        font=("Segoe UI", 10),
        state="disabled",
    )
    scrollbar = ttk.Scrollbar(results_frame, orient="vertical", command=output.yview)
    output.configure(yscrollcommand=scrollbar.set)
    output.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    output.tag_configure("heading", font=("Segoe UI", 10, "bold"), foreground="#12324A")
    output.tag_configure("pass", foreground="#18794E")
    output.tag_configure("risk", foreground="#A15C00")
    output.tag_configure("intro", foreground="#536775")

    def show_results():
        checks = run_security_walkthrough()
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert(
            "end",
            "The walkthrough is complete. No patient details are displayed.\n\n",
            "intro",
        )
        for title, status, explanation, passed in checks:
            output.insert("end", f"{title}\n", "heading")
            output.insert("end", f"{status}\n", "pass" if passed else "risk")
            output.insert("end", f"{explanation}\n\n")
        output.configure(state="disabled")
        output.see("1.0")

    ttk.Button(
        page,
        text="Run security walkthrough",
        style="Run.TButton",
        command=show_results,
    ).pack(anchor="e", pady=(16, 0))

    root.mainloop()


if __name__ == "__main__":
    main()
