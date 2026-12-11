// Types for the parts of subnet.js that TypeScript code uses.
export type IpVersion = 4 | 6;
export function parseIPv4(s: string): bigint | null;
export function parseIPv6(s: string): bigint | null;
export function fmt(version: IpVersion, n: bigint): string;
export function classify(version: IpVersion, addr: bigint): { label: string; kind: "public" | "private" | "special" };
