package com.liskovsoft.sharedutils.okhttp;

import androidx.annotation.NonNull;

import com.liskovsoft.sharedutils.mylogger.Log;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import okhttp3.Dns;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.dnsoverhttps.DnsOverHttps;

/**
 * DNS-over-HTTPS (DoH) resolver with automatic failover across popular public providers.
 * Remembers the last working provider so subsequent lookups stay fast.
 * Falls back to {@link Dns#SYSTEM} if all DoH endpoints fail.
 */
public class AutoFallbackDohDns implements Dns {
    private static final String TAG = AutoFallbackDohDns.class.getSimpleName();
    private static final long DOH_TIMEOUT_SEC = 4;

    private static volatile AutoFallbackDohDns sInstance;

    private final List<ProviderEntry> mProviders = new ArrayList<>();
    private volatile int mActiveIndex = 0;

    private static final class ProviderEntry {
        final String name;
        final Dns dns;

        ProviderEntry(String name, Dns dns) {
            this.name = name;
            this.dns = dns;
        }
    }

    public static AutoFallbackDohDns instance(OkHttpClient bootstrapBase) {
        if (sInstance == null) {
            synchronized (AutoFallbackDohDns.class) {
                if (sInstance == null) {
                    sInstance = new AutoFallbackDohDns(bootstrapBase);
                }
            }
        }
        return sInstance;
    }

    private AutoFallbackDohDns(OkHttpClient bootstrapBase) {
        OkHttpClient bootstrapClient = bootstrapBase.newBuilder()
                .dns(Dns.SYSTEM)
                .connectTimeout(DOH_TIMEOUT_SEC, TimeUnit.SECONDS)
                .readTimeout(DOH_TIMEOUT_SEC, TimeUnit.SECONDS)
                .writeTimeout(DOH_TIMEOUT_SEC, TimeUnit.SECONDS)
                .build();

        addDohProvider(bootstrapClient, "Cloudflare", "https://cloudflare-dns.com/dns-query", "1.1.1.1", "1.0.0.1");
        addDohProvider(bootstrapClient, "Google", "https://dns.google/dns-query", "8.8.8.8", "8.8.4.4");
        addDohProvider(bootstrapClient, "Quad9", "https://dns.quad9.net/dns-query", "9.9.9.9", "149.112.112.112");
        addDohProvider(bootstrapClient, "AdGuard", "https://dns.adguard-dns.com/dns-query", "94.140.14.14", "94.140.15.15");
        addDohProvider(bootstrapClient, "OpenDNS", "https://doh.opendns.com/dns-query", "208.67.222.222", "208.67.220.220");
        addDohProvider(bootstrapClient, "CleanBrowsing", "https://doh.cleanbrowsing.org/doh/security-filter/", "185.228.168.9", "185.228.169.9");
        addDohProvider(bootstrapClient, "ControlD", "https://freedns.controld.com/p0", "76.76.2.0", "76.76.10.0");
        addDohProvider(bootstrapClient, "Mullvad", "https://dns.mullvad.net/dns-query", "194.242.2.2", "194.242.2.3");
        addDohProvider(bootstrapClient, "Yandex", "https://common.dot.dns.yandex.net/dns-query", "77.88.8.8", "77.88.8.1");
        mProviders.add(new ProviderEntry("System", Dns.SYSTEM));
    }

    private void addDohProvider(OkHttpClient bootstrapClient, String name, String url, String... bootstrapIps) {
        HttpUrl parsedUrl = HttpUrl.parse(url);
        if (parsedUrl == null) {
            Log.w(TAG, "Skipping invalid DoH URL for " + name + ": " + url);
            return;
        }

        List<InetAddress> bootstrapHosts = new ArrayList<>();
        for (String ip : bootstrapIps) {
            try {
                bootstrapHosts.add(InetAddress.getByName(ip));
            } catch (UnknownHostException e) {
                Log.w(TAG, "Invalid bootstrap IP for " + name + ": " + ip);
            }
        }

        DnsOverHttps doh = new DnsOverHttps.Builder()
                .client(bootstrapClient)
                .url(parsedUrl)
                .bootstrapDnsHosts(bootstrapHosts)
                .includeIPv6(false)
                .build();

        mProviders.add(new ProviderEntry(name, doh));
    }

    @NonNull
    @Override
    public List<InetAddress> lookup(@NonNull String hostname) throws UnknownHostException {
        int count = mProviders.size();
        int start = mActiveIndex;
        UnknownHostException lastError = null;

        for (int i = 0; i < count; i++) {
            int idx = (start + i) % count;
            ProviderEntry entry = mProviders.get(idx);
            try {
                List<InetAddress> addresses = entry.dns.lookup(hostname);
                if (!addresses.isEmpty()) {
                    if (idx != mActiveIndex) {
                        Log.i(TAG, "Switched active DNS to " + entry.name + " for " + hostname);
                        mActiveIndex = idx;
                    }
                    return addresses;
                }
            } catch (UnknownHostException e) {
                lastError = e;
                Log.w(TAG, "DNS " + entry.name + " failed for " + hostname + ": " + e.getMessage());
            } catch (Exception e) {
                lastError = new UnknownHostException("DNS " + entry.name + " error for " + hostname + ": " + e.getMessage());
                Log.w(TAG, lastError.getMessage());
            }
        }

        if (lastError != null) {
            throw lastError;
        }
        throw new UnknownHostException("All DoH providers failed to resolve " + hostname);
    }

    public String getActiveProviderName() {
        return mProviders.get(mActiveIndex).name;
    }

    public void reset() {
        mActiveIndex = 0;
    }
}
