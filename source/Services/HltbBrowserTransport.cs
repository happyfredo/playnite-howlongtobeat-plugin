using CommonPluginsShared;
using Playnite.SDK;
using Playnite.SDK.Data;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace HowLongToBeat.Services
{
    /// <summary>
    /// Sends HowLongToBeat requests from inside Playnite's embedded Chromium (offscreen WebView).
    /// <para>
    /// HLTB answers raw HttpClient calls with an anti-bot "Client Challenge" HTML page (HTTP 200).
    /// A real browser context solves the challenge once, keeps the resulting cookies, and its
    /// fetch() calls carry the right TLS/UA fingerprint. Requests are therefore executed with
    /// fetch() in a page loaded on https://howlongtobeat.com (same origin, credentials included).
    /// </para>
    /// </summary>
    internal sealed class HltbBrowserTransport : IDisposable
    {
        private static readonly ILogger Logger = LogManager.GetLogger();

        private const string BaseUrl = "https://howlongtobeat.com";
        private static readonly TimeSpan ChallengeTimeout = TimeSpan.FromSeconds(45);
        private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan SessionMaxAge = TimeSpan.FromMinutes(20);

        // Headers a browser fetch() is not allowed to set; the browser provides them itself.
        private static readonly HashSet<string> ForbiddenHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "User-Agent", "Origin", "Referer", "Cookie", "Host", "Content-Length", "Connection", "Accept-Encoding"
        };

        private readonly SemaphoreSlim initLock = new SemaphoreSlim(1, 1);
        private IWebView webView;
        private DateTime sessionStartedUtc = DateTime.MinValue;
        private bool disposed;

        /// <summary>
        /// When set, callers should skip HttpClient and go straight to the browser transport.
        /// Set after a challenge page has been seen, cleared after a while to retry plain HTTP.
        /// </summary>
        public DateTime PreferBrowserUntilUtc { get; private set; } = DateTime.MinValue;

        public bool PreferBrowser => DateTime.UtcNow < PreferBrowserUntilUtc;

        public void MarkChallengeSeen(string context)
        {
            PreferBrowserUntilUtc = DateTime.UtcNow.AddMinutes(30);
            try { Logger.Warn($"HLTB: anti-bot challenge detected ({context}); switching to WebView transport for 30 min"); } catch { }
        }

        /// <summary>
        /// True when the body is an anti-bot interstitial instead of the expected content.
        /// </summary>
        public static bool IsChallengePage(string body)
        {
            if (string.IsNullOrWhiteSpace(body))
            {
                return false;
            }

            string head = body.Length > 4000 ? body.Substring(0, 4000) : body;
            return head.IndexOf("<title>Client Challenge</title>", StringComparison.OrdinalIgnoreCase) >= 0
                || head.IndexOf("Just a moment...", StringComparison.OrdinalIgnoreCase) >= 0
                || head.IndexOf("cf-challenge", StringComparison.OrdinalIgnoreCase) >= 0
                || head.IndexOf("challenge-platform", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// True when a JSON endpoint returned something that is not JSON (typically an HTML page).
        /// </summary>
        public static bool LooksLikeNonJson(string body)
        {
            if (string.IsNullOrWhiteSpace(body))
            {
                return false;
            }

            char c = body.TrimStart()[0];
            return c != '{' && c != '[';
        }

        /// <summary>
        /// Executes an HTTP request through the WebView. Returns (body, status); status 0 on failure.
        /// </summary>
        public async Task<(string body, int status)> SendAsync(string method, string url, string jsonBody = null, IEnumerable<KeyValuePair<string, string>> headers = null, CancellationToken cancellationToken = default)
        {
            if (disposed)
            {
                return (string.Empty, 0);
            }

            for (int attempt = 1; attempt <= 2; attempt++)
            {
                bool ready = await EnsureSessionAsync(forceReload: attempt > 1, cancellationToken).ConfigureAwait(false);
                if (!ready)
                {
                    return (string.Empty, 0);
                }

                var result = await FetchInPageAsync(method, url, jsonBody, headers, cancellationToken).ConfigureAwait(false);
                if (result.status != 0 && !IsChallengePage(result.body))
                {
                    return result;
                }

                try { Logger.Warn($"HLTB WebView: attempt {attempt} for {method} {url} returned status={result.status} challenge={IsChallengePage(result.body)}"); } catch { }
            }

            return (string.Empty, 0);
        }

        private async Task<bool> EnsureSessionAsync(bool forceReload, CancellationToken cancellationToken)
        {
            await initLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                bool expired = DateTime.UtcNow - sessionStartedUtc > SessionMaxAge;
                if (webView != null && !forceReload && !expired)
                {
                    return true;
                }

                // IWebView exposes no IsDisposed: the view is only disposed in Dispose(), which also nulls the field.
                if (webView == null)
                {
                    // No custom UserAgent: the challenge checks that the UA matches the real Chromium build.
                    webView = API.Instance.WebViews.CreateOffscreenView(new WebViewSettings { JavaScriptEnabled = true });
                }

                webView.Navigate(BaseUrl + "/");
                DateTime deadline = DateTime.UtcNow + ChallengeTimeout;
                await Task.Delay(1000, cancellationToken).ConfigureAwait(false);

                while (DateTime.UtcNow < deadline)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        var res = await webView.EvaluateScriptAsync(
                            "(function(){return JSON.stringify({t:document.title||'',s:document.readyState,h:location.host,n:!!document.getElementById('__NEXT_DATA__')});})()"
                        ).ConfigureAwait(false);

                        if (res != null && res.Success && res.Result is string json)
                        {
                            var state = Serialization.FromJson<Dictionary<string, object>>(json);
                            string title = state != null && state.ContainsKey("t") ? state["t"]?.ToString() ?? string.Empty : string.Empty;
                            string ready = state != null && state.ContainsKey("s") ? state["s"]?.ToString() ?? string.Empty : string.Empty;
                            string host = state != null && state.ContainsKey("h") ? state["h"]?.ToString() ?? string.Empty : string.Empty;
                            bool hasNext = state != null && state.ContainsKey("n") && state["n"] is bool b && b;

                            bool challenge = title.IndexOf("Client Challenge", StringComparison.OrdinalIgnoreCase) >= 0
                                || title.IndexOf("Just a moment", StringComparison.OrdinalIgnoreCase) >= 0;

                            if (!challenge && ready == "complete" && host.EndsWith("howlongtobeat.com", StringComparison.OrdinalIgnoreCase) && hasNext)
                            {
                                sessionStartedUtc = DateTime.UtcNow;
                                try { Logger.Info("HLTB WebView: session ready (challenge cleared)"); } catch { }
                                return true;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        // "V8Context not ready" while the page is navigating: just wait.
                        Common.LogDebug($"HLTB WebView: waiting for page ({ex.Message})");
                    }

                    await Task.Delay(750, cancellationToken).ConfigureAwait(false);
                }

                try { Logger.Warn($"HLTB WebView: page not ready after {ChallengeTimeout.TotalSeconds}s (challenge not cleared?)"); } catch { }
                return false;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            catch (Exception ex)
            {
                Common.LogError(ex, false, "HLTB WebView: session init failed");
                return false;
            }
            finally
            {
                initLock.Release();
            }
        }

        private async Task<(string body, int status)> FetchInPageAsync(string method, string url, string jsonBody, IEnumerable<KeyValuePair<string, string>> headers, CancellationToken cancellationToken)
        {
            try
            {
                var headerMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (headers != null)
                {
                    foreach (var h in headers)
                    {
                        if (string.IsNullOrWhiteSpace(h.Key) || h.Value == null || ForbiddenHeaders.Contains(h.Key))
                        {
                            continue;
                        }
                        headerMap[h.Key] = h.Value;
                    }
                }

                if (jsonBody != null && !headerMap.ContainsKey("Content-Type"))
                {
                    headerMap["Content-Type"] = "application/json";
                }

                string id = "r" + Guid.NewGuid().ToString("N");
                var init = new Dictionary<string, object>
                {
                    { "method", string.IsNullOrEmpty(method) ? "GET" : method.ToUpperInvariant() },
                    { "headers", headerMap },
                    { "credentials", "include" },
                    { "cache", "no-store" }
                };
                if (jsonBody != null)
                {
                    init["body"] = jsonBody;
                }

                // Same-origin relative URL when possible (keeps cookies, avoids CORS).
                string target = url.StartsWith(BaseUrl, StringComparison.OrdinalIgnoreCase) ? url.Substring(BaseUrl.Length) : url;

                string start =
                    "(function(){window.__hltb=window.__hltb||{};var id=" + Serialization.ToJson(id) + ";" +
                    "fetch(" + Serialization.ToJson(target) + "," + Serialization.ToJson(init) + ")" +
                    ".then(function(r){return r.text().then(function(t){window.__hltb[id]={s:r.status,b:t};});})" +
                    ".catch(function(e){window.__hltb[id]={s:0,b:String(e)};});return id;})()";

                var started = await webView.EvaluateScriptAsync(start).ConfigureAwait(false);
                if (started == null || !started.Success)
                {
                    try { Logger.Warn($"HLTB WebView: fetch start failed: {started?.Message}"); } catch { }
                    return (string.Empty, 0);
                }

                string poll =
                    "(function(){var r=window.__hltb&&window.__hltb[" + Serialization.ToJson(id) + "];" +
                    "if(!r)return null;delete window.__hltb[" + Serialization.ToJson(id) + "];return JSON.stringify(r);})()";

                DateTime deadline = DateTime.UtcNow + RequestTimeout;
                while (DateTime.UtcNow < deadline)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await Task.Delay(150, cancellationToken).ConfigureAwait(false);

                    var res = await webView.EvaluateScriptAsync(poll).ConfigureAwait(false);
                    if (res != null && res.Success && res.Result is string json && !string.IsNullOrEmpty(json))
                    {
                        var payload = Serialization.FromJson<FetchPayload>(json);
                        return (payload?.b ?? string.Empty, payload?.s ?? 0);
                    }
                }

                try { Logger.Warn($"HLTB WebView: {method} {url} timed out after {RequestTimeout.TotalSeconds}s"); } catch { }
                return (string.Empty, 0);
            }
            catch (OperationCanceledException)
            {
                return (string.Empty, 0);
            }
            catch (Exception ex)
            {
                Common.LogError(ex, false, $"HLTB WebView: {method} {url} failed");
                return (string.Empty, 0);
            }
        }

        private class FetchPayload
        {
            public int s { get; set; }
            public string b { get; set; }
        }

        public void Dispose()
        {
            if (disposed)
            {
                return;
            }
            disposed = true;

            try { webView?.Dispose(); } catch { }
            webView = null;
            try { initLock.Dispose(); } catch { }
        }
    }
}
