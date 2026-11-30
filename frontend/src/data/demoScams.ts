import type { Channel } from '../api/types';

export interface DemoText {
  label: string;
  channel: Channel;
  content: string;
}

/** Synthetic examples — numbers and addresses are fake. */
export const DEMO_TEXTS: DemoText[] = [
  {
    label: 'Wallet OTP SMS',
    channel: 'SMS',
    content:
      'Dear customer, your bKash account will be BLOCKED within 2 hours. Share the OTP 482913 sent to 01712345678 to verify: http://bkash-verify-secure.xyz/login',
  },
  {
    label: 'Lottery fee email',
    channel: 'EMAIL',
    content:
      'CONGRATULATIONS! You have won $850,000 in the International Mobile Lottery. To release your prize pay a processing fee of $250 to account 0123456789012 and reply with your NID 1990123456789 to claims.office@lotto-winners.org',
  },
  {
    label: 'Parcel delivery',
    channel: 'SMS',
    content: 'Your parcel could not be delivered due to an incomplete address. Update details here: https://bit.ly/3xPkgUpd',
  },
  {
    label: 'Boss gift cards',
    channel: 'MESSAGING_APP',
    content:
      'Hi, this is your manager. I am in a meeting — can you quickly buy 5 Google Play gift cards and send me the codes? I will reimburse you today. Keep this between us.',
  },
  {
    label: 'Crypto returns',
    channel: 'SOCIAL_MEDIA',
    content:
      'Earn 30% daily returns guaranteed! Join our crypto trading signal group. Send 0.05 BTC to start, withdraw anytime. Limited slots!!!',
  },
  {
    label: 'Safe: team update',
    channel: 'EMAIL',
    content: 'Hi team, the quarterly all-hands is moved to Thursday 3pm in Room 4B. Agenda attached in the shared drive.',
  },
];

export const DEMO_URLS: { label: string; url: string }[] = [
  { label: 'Homograph PayPal', url: 'https://xn--pypal-4ve.com/signin?session=8f2a' },
  { label: 'Typosquat Microsoft', url: 'http://k8f3qz7x2m.secure-login.micros0ft-support.top/reset' },
  { label: '@-trick link', url: 'https://paypal.com@evil-host.ru/verify' },
  { label: 'Shortened link', url: 'https://bit.ly/3xPkgUpd' },
  { label: 'Safe: Google Maps', url: 'https://www.google.com/maps' },
];
