import type { NextConfig } from "next";

// The console talks only to the control/telemetry API (Arch §6.13). In dev that is the
// loopback-only `ff-console-api`; nothing else is fetched at runtime (fonts are self-hosted).
const api = process.env.FF_CONSOLE_API ?? "http://127.0.0.1:7341";

const config: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    const routes = [{ source: "/api/v1/:path*", destination: `${api}/api/v1/:path*` }];
    // Dev only: the API's synthetic identity provider. The pilot build signs in with the real one.
    if (process.env.NEXT_PUBLIC_FF_AUTH_MODE !== "pilot") routes.push({ source: "/dev/idp/:path*", destination: `${api}/dev/idp/:path*` });
    return routes;
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "X-Robots-Tag", value: "noindex, nofollow" },
        ],
      },
    ];
  },
};

export default config;
