import type { RequestHandler } from "express";

/** At most `perMinute` requests a minute from one address (`req.ip`), counted in this process. */
export function rateLimit(perMinute: number): RequestHandler {
	let counts = new Map<string, number>();
	let windowStart = Date.now();
	return (req, res, next) => {
		const now = Date.now();
		if (now - windowStart >= 60_000) {
			counts = new Map();
			windowStart = now;
		}
		const ip = req.ip ?? "";
		const n = (counts.get(ip) ?? 0) + 1;
		counts.set(ip, n);
		if (n <= perMinute) return next();
		res
			.status(429)
			.set(
				"retry-after",
				String(Math.ceil((windowStart + 60_000 - now) / 1000)),
			)
			.json({
				error: "temporarily_unavailable",
				error_description: "Too many requests. Try again in a minute.",
				code: "rate_limited",
			});
	};
}
