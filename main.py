import streamlit as st
import re
import tldextract
import validators

st.set_page_config(
    page_title="Phishing Link Detector",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Phishing Link Detector")
st.write("Analyze URLs for common phishing indicators.")

def analyze_url(url):
    score = 0
    reasons = []

    if not validators.url(url):
        return -1, ["Invalid URL format"]

    if not url.startswith("https://"):
        score += 1
        reasons.append("Website does not use HTTPS")

    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 2
        reasons.append("Uses IP address instead of domain name")

    if url.count('.') > 3:
        score += 1
        reasons.append("Too many subdomains")

    suspicious_words = [
        "login",
        "verify",
        "secure",
        "update",
        "bank",
        "account",
        "signin",
        "password",
        "wallet"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 1
            reasons.append(f"Contains suspicious keyword: {word}")

    ext = tldextract.extract(url)

    if len(ext.domain) < 3:
        score += 1
        reasons.append("Suspiciously short domain")

    return score, reasons


url = st.text_input("Enter URL to Analyze")

if st.button("Analyze URL"):

    if url:

        score, reasons = analyze_url(url)

        if score == -1:
            st.error("Invalid URL")
        else:

            st.subheader("Analysis Result")

            if score <= 1:
                st.success("✅ Safe")
            elif score <= 3:
                st.warning("⚠️ Suspicious")
            else:
                st.error("🚨 Potential Phishing Website")

            st.progress(min(score * 15, 100))

            st.write(f"**Risk Score:** {score}")

            if reasons:
                st.subheader("Detected Issues")

                for item in reasons:
                    st.write("•", item)
            else:
                st.success("No major phishing indicators found.")

    else:
        st.warning("Please enter a URL.")