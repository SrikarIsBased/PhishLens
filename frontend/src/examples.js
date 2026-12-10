// Built-in demo inputs. All are made-up examples written for this project.
export const URL_EXAMPLES = [
  { label: 'Fake SBI KYC', value: 'http://sbi-kyc-update.online/login/verify.php' },
  { label: 'Look-alike Paytm', value: 'https://paytrn-rewards.xyz/claim?user=9876543210' },
  { label: 'IP address login', value: 'http://185.220.101.45/hdfcbank/netbanking/login' },
  { label: 'Shortened link', value: 'https://bit.ly/3xKycUpd8' },
  { label: 'Short link (live expand)', value: 'https://bit.ly/python' },
  { label: 'Fake APK', value: 'https://icici-secure-app.top/download/iMobile.apk' },
  { label: 'Real SBI', value: 'https://onlinesbi.sbi/' },
  { label: 'Real Amazon', value: 'https://www.amazon.in/gp/your-account/order-history' },
]

export const MESSAGE_EXAMPLES = [
  {
    label: 'KYC + OTP',
    value: 'Dear Customer, your SBI account will be BLOCKED today due to pending KYC. Update immediately at http://sbi-kyc-update.online/login and share the OTP sent to your mobile. Do not share with anyone.',
  },
  {
    label: 'Pay-to-receive refund',
    value: 'Congratulations! You have won a cashback of Rs. 5,000 from PhonePe. To receive the amount, approve the collect request and enter your UPI PIN. Offer expires in 30 minutes!!!',
  },
  {
    label: 'Electricity bill',
    value: 'Dear consumer your electricity power will be disconnected tonight at 9.30 pm because your previous month bill was not updated. Please immediately contact our electricity officer 9876543210.',
  },
  {
    label: 'Task job scam',
    value: 'Part time job! Earn Rs 3000 daily by liking YouTube videos. Work from home, no investment. Join our Telegram task group: https://t.ly/earn-daily',
  },
  {
    label: 'Digital arrest',
    value: 'This is CBI cyber crime department. A FedEx parcel in your name contains drugs. An arrest warrant has been issued. Install AnyDesk and stay on video call, keep this confidential.',
  },
  {
    label: 'Genuine delivery SMS',
    value: 'Your Amazon order #402-1234567 has been shipped and will arrive on Friday. Track it in the Amazon app.',
  },
]

export const QR_EXAMPLES = [
  { label: 'Fake refund UPI QR', src: '/demo/qr-refund-upi.png' },
  { label: 'Phishing link QR', src: '/demo/qr-phish-url.png' },
  { label: 'Normal shop UPI QR', src: '/demo/qr-shop-upi.png' },
]

export const EMAIL_EXAMPLES = [
  { label: 'Fake SBI KYC email', src: '/demo/email-fake-sbi.eml' },
  { label: 'Invoice with .pdf.exe', src: '/demo/email-invoice-malware.eml' },
  { label: 'Genuine Amazon email', src: '/demo/email-genuine-amazon.eml' },
]
