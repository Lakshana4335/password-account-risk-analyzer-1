import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from analyzer import analyze_password
from generator import generate_passphrase, generate_password
from risk import assess_account

st.set_page_config(page_title="Password & Account Risk Analyzer", layout="wide")

LEVEL_COLORS = {"Low": "#16a34a", "Medium": "#f59e0b",
                "High": "#f97316", "Critical": "#dc2626"}
STRENGTH_COLORS = {"Strong": "#16a34a", "Moderate": "#f59e0b", "Weak": "#dc2626"}

# ---------- Styling ----------
st.markdown("""
<style>
#MainMenu, footer {visibility: hidden;}
.block-container {padding-top: 2rem; max-width: 1250px;}
.hero {padding: 1.6rem 1.8rem; border-radius: 16px; margin-bottom: 1.4rem;
       background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);}
.hero-title {font-size: 2.1rem; font-weight: 700; color: #ffffff; margin: 0;}
.hero-sub {color: #cbd5e1; margin-top: .4rem; font-size: 1rem;}
.kpi {border-radius: 14px; padding: 1.1rem 1.3rem; background: #ffffff;
      border: 1px solid #e5e7eb; box-shadow: 0 1px 3px rgba(0,0,0,.06);}
.kpi .label {font-size: .78rem; text-transform: uppercase;
             letter-spacing: .08em; color: #6b7280;}
.kpi .value {font-size: 2rem; font-weight: 700; line-height: 1.2;}
.kpi .sub {font-size: .85rem; color: #6b7280;}
.check {padding: .25rem 0; font-size: .95rem;}
.rec {border-left: 5px solid #999; padding: .65rem .9rem; border-radius: 8px;
      margin-bottom: .6rem; background: #f8fafc; color: #111827;}
.rec .muted {color: #4b5563; font-size: .9rem;}
.section {font-size: 1.05rem; font-weight: 650; margin: 1.1rem 0 .5rem;}
</style>
""", unsafe_allow_html=True)


def kpi(label, value, color, sub):
    return (f'<div class="kpi"><div class="label">{label}</div>'
            f'<div class="value" style="color:{color}">{value}</div>'
            f'<div class="sub">{sub}</div></div>')


def check_row(ok, text):
    icon = "✔" if ok else "✘"
    color = "#16a34a" if ok else "#dc2626"
    return (f'<div class="check"><span style="color:{color};font-weight:700">'
            f'{icon}</span>&nbsp; {text}</div>')


def rec_card(title, text, color):
    return (f'<div class="rec" style="border-left-color:{color}"><b>{title}</b>'
            f'<br><span class="muted">{text}</span></div>')


def draw_gauge(score):
    bands = [(0, 25, "#16a34a", "Low"), (25, 50, "#f59e0b", "Medium"),
             (50, 75, "#f97316", "High"), (75, 100, "#dc2626", "Critical")]
    fig, ax = plt.subplots(figsize=(6, 1.3))
    fig.patch.set_facecolor("white")
    for lo, hi, color, name in bands:
        ax.barh(0, hi - lo, left=lo, color=color, height=0.45, edgecolor="white")
        ax.text((lo + hi) / 2, 0, name, ha="center", va="center",
                color="white", fontsize=9, fontweight="bold")
    ax.scatter([score], [0.42], marker="v", s=200, color="#111827",
               edgecolor="white", zorder=5)
    ax.text(score, 0.7, str(score), ha="center", va="bottom",
            fontsize=11, fontweight="bold", color="#111827")
    ax.set_xlim(-1, 101)
    ax.set_ylim(-0.4, 1.1)
    ax.axis("off")
    fig.tight_layout()
    return fig


def build_checks(result):
    labels = [f[0] for f in result["findings"]]
    return [
        (result["length"] >= 12, "At least 12 characters"),
        (result["has_lower"], "Contains lowercase letters"),
        (result["has_upper"], "Contains uppercase letters"),
        (result["has_digit"], "Contains numbers"),
        (result["has_special"], "Contains special characters"),
        ("Common password" not in labels, "Not a commonly used password"),
        ("Repeated characters" not in labels, "No repeated characters"),
        ("Sequential pattern" not in labels, "No simple sequences"),
    ]


# ---------- Sidebar ----------
with st.sidebar:
    st.markdown("### About")
    st.write("Evaluates password strength and common account security "
             "practices using predefined rules, and generates strong passwords.")
    st.markdown("### Risk levels")
    st.markdown("- **Low**: 0 to 24\n- **Medium**: 25 to 49\n"
                "- **High**: 50 to 74\n- **Critical**: 75 to 100")
    st.markdown("### Privacy")
    st.write("Use sample test passwords only. Nothing is stored, logged "
             "or sent to any external service.")

# ---------- Header ----------
st.markdown("""
<div class="hero">
  <div class="hero-title">Password &amp; Account Risk Analyzer</div>
  <div class="hero-sub">Password strength evaluation, account security risk
  assessment and secure password generation. Sample passwords only; nothing
  is stored or transmitted.</div>
</div>
""", unsafe_allow_html=True)

tab_analyze, tab_gen = st.tabs(["Analyzer", "Password Generator"])

# =====================================================================
# TAB 1: ANALYZER
# =====================================================================
with tab_analyze:
    left, right = st.columns([1, 1.6], gap="large")

    with left:
        with st.container(border=True):
            st.markdown("#### Test password")
            pw = st.text_input("Sample password", type="password",
                               placeholder="Type a sample password",
                               label_visibility="collapsed")
            st.markdown("#### Account checklist")
            mfa = st.toggle("MFA (multi-factor authentication) is enabled")
            reuse = st.toggle("This password is used on other accounts")
            recovery = st.toggle("Recovery email/phone is secure and up to date")
            alerts = st.toggle("Login alerts are turned on")

    with right:
        if not pw:
            with st.container(border=True):
                st.markdown("#### Results")
                st.write("Enter a sample password to see the analysis. Flip the "
                         "checklist toggles to watch the risk score change.")
        else:
            result = analyze_password(pw)
            account = assess_account(result["category"], mfa, reuse,
                                     recovery, alerts)
            checks = build_checks(result)
            passed = sum(1 for ok, _ in checks if ok)

            k1, k2 = st.columns(2)
            k1.markdown(kpi("Password strength", result["category"],
                            STRENGTH_COLORS[result["category"]],
                            f"{passed} of {len(checks)} checks passed"),
                        unsafe_allow_html=True)
            k2.markdown(kpi("Account risk", account["category"],
                            LEVEL_COLORS[account["category"]],
                            f"Score {account['score']} out of 100"),
                        unsafe_allow_html=True)

            st.markdown('<div class="section">Risk gauge</div>',
                        unsafe_allow_html=True)
            fig = draw_gauge(account["score"])
            st.pyplot(fig, use_container_width=True)
            plt.close(fig)

            st.markdown('<div class="section">Password checks</div>',
                        unsafe_allow_html=True)
            c1, c2 = st.columns(2)
            c1.markdown("".join(check_row(ok, t) for ok, t in checks[:4]),
                        unsafe_allow_html=True)
            c2.markdown("".join(check_row(ok, t) for ok, t in checks[4:]),
                        unsafe_allow_html=True)

            st.markdown('<div class="section">Recommended actions</div>',
                        unsafe_allow_html=True)
            cards = []
            for problem, points, advice in account["issues"]:
                color = ("#dc2626" if points >= 25
                         else "#f97316" if points >= 15 else "#f59e0b")
                cards.append(rec_card(f"{problem} (+{points} points)",
                                      advice, color))
            for problem, _, advice in result["findings"]:
                cards.append(rec_card(problem, advice, "#2563eb"))
            if cards:
                st.markdown("".join(cards), unsafe_allow_html=True)
            else:
                st.success("No issues found. Keep using a unique password with MFA.")

            if account["issues"]:
                st.markdown('<div class="section">Risk points by issue</div>',
                            unsafe_allow_html=True)
                df = pd.DataFrame(
                    {"Risk points": [pts for _, pts, _ in account["issues"]]},
                    index=[p for p, _, _ in account["issues"]])
                st.bar_chart(df, horizontal=True, color="#2563eb")

            st.caption("Educational score only. A strong result does not "
                       "guarantee that an account is secure.")

# =====================================================================
# TAB 2: PASSWORD GENERATOR
# =====================================================================
with tab_gen:
    g_left, g_right = st.columns([1, 1.6], gap="large")

    with g_left:
        with st.container(border=True):
            st.markdown("#### Generator options")
            mode = st.radio("Type", ["Password", "Passphrase"], horizontal=True)

            if mode == "Password":
                length = st.slider("Length", 8, 64, 16)
                use_lower = st.toggle("Lowercase letters (a-z)", value=True)
                use_upper = st.toggle("Uppercase letters (A-Z)", value=True)
                use_digits = st.toggle("Numbers (0-9)", value=True)
                use_symbols = st.toggle("Symbols (!@#$...)", value=True)
                avoid = st.toggle("Avoid look-alike characters (l, 1, I, O, 0)")
            else:
                n_words = st.slider("Number of words", 4, 8, 6)
                sep_name = st.selectbox("Separator", ["Hyphen -", "Dot .",
                                                      "Underscore _", "Space"])
                separator = {"Hyphen -": "-", "Dot .": ".",
                             "Underscore _": "_", "Space": " "}[sep_name]
                cap = st.toggle("Capitalize words", value=True)
                add_num = st.toggle("Add a number at the end", value=True)

            go = st.button("Generate", type="primary", use_container_width=True)

    with g_right:
        with st.container(border=True):
            st.markdown("#### Generated result")
            if not go:
                st.write("Choose your options and click **Generate**.")
            else:
                try:
                    if mode == "Password":
                        value, bits = generate_password(
                            length, use_lower, use_upper, use_digits,
                            use_symbols, avoid)
                    else:
                        value, bits = generate_passphrase(
                            n_words, separator, cap, add_num)
                except ValueError as e:
                    st.error(str(e))
                    value = None

                if value:
                    st.code(value, language=None)  # use the copy icon at the top right
                    result = analyze_password(value)
                    checks = build_checks(result)
                    passed = sum(1 for ok, _ in checks if ok)

                    k1, k2 = st.columns(2)
                    k1.markdown(kpi("Strength check", result["category"],
                                    STRENGTH_COLORS[result["category"]],
                                    f"{passed} of {len(checks)} checks passed"),
                                unsafe_allow_html=True)
                    k2.markdown(kpi("Estimated entropy", f"{bits} bits",
                                    "#2563eb",
                                    "Higher is better. Aim for 70+ bits."),
                                unsafe_allow_html=True)

                    if mode == "Passphrase":
                        st.caption("This demo word list is small, so passphrases "
                                   "carry fewer bits than random passwords. Use "
                                   "more words, or a larger word list, for real use.")

        st.caption("Generated passwords are created with Python's secrets "
                   "module, shown once, and never saved or logged.")