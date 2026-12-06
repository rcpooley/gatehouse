import { isIPv6 } from "node:net";
import type { RequestHandler } from "express";

/** One visitor usually has a whole IPv6 /64, so that counts as one address. */
export function addressKey(ip: string): string {
	if (!isIPv6(ip) || ip.includes(".")) return ip;
	const [head = "", tail] = ip.split("::");
	const left = head ? head.split(":") : [];
	const right = tail ? tail.split(":") : [];
	const gap = tail === undefined ? 0 : 8 - left.length - right.length;
	const groups = [...left, ...Array<string>(gap).fill("0"), ...right];
	return groups
		.slice(0, 4)
		.map((g) => Number.parseInt(g, 16).toString(16))
		.join(":");
}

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
		const ip = addressKey(req.ip ?? "");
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
