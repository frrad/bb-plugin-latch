/**
 * Detects Android browsers/WebViews that are not standalone Google Chrome
 * (e.g. Firefox for Android, Android WebView, Samsung Internet, Edge, Opera).
 */
export function isAndroidNonChrome(userAgent: string): boolean {
  if (!/Android/i.test(userAgent)) return false;
  // Android WebView includes "; wv)" alongside "Chrome/".
  if (/;\s*wv\)/i.test(userAgent)) return true;
  if (/Firefox|FxiOS|EdgA|OPR|SamsungBrowser/i.test(userAgent)) return true;
  return !/Chrome\//i.test(userAgent);
}

/**
 * Builds an Android Intent URI that opens the given HTTP(S) URL in Chrome
 * (`com.android.chrome`) if installed, falling back to the original URL
 * (e.g. in Firefox or the default browser) if Chrome is not installed.
 */
export function buildAndroidChromeIntentUrl(url: string): string {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return url;
  }
  const scheme = parsed.protocol.slice(0, -1);
  // Omit any #hash from the intent path so it cannot collide with #Intent;...
  const hostAndPath = `${parsed.host}${parsed.pathname}${parsed.search}`;
  const fallback = encodeURIComponent(url);
  return `intent://${hostAndPath}#Intent;scheme=${scheme};package=com.android.chrome;S.browser_fallback_url=${fallback};end`;
}

/**
 * Returns an Android Chrome intent URI on Android non-Chrome browsers/WebViews,
 * or the original URL everywhere else (including Android Chrome, iOS, desktop).
 */
export function preferAndroidChromeUrl(
  url: string,
  userAgent: string = typeof navigator !== "undefined" ? navigator.userAgent : "",
): string {
  return isAndroidNonChrome(userAgent) ? buildAndroidChromeIntentUrl(url) : url;
}
