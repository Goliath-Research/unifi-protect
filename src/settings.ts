/* Copyright(C) 2017-2026, HJD (https://github.com/hjdhjd). All rights reserved.
 *
 * settings.ts: Settings and constants for UniFi Protect.
 */

// Number of API errors to accept before we backoff so we don't slam a Protect controller.
export const PROTECT_API_ERROR_LIMIT = 10;

// Interval, in seconds, to wait before trying to access the API again once we've hit the PROTECT_API_ERROR_LIMIT threshold.
export const PROTECT_API_RETRY_INTERVAL = 300;

// Protect API response timeout, in milliseconds. This should never be greater than 5000 ms.
export const PROTECT_API_TIMEOUT = 3500;

// Livestream heartbeat timeout, in milliseconds. If no data is received within this interval, the livestream is considered unresponsive and the connection is closed.
export const PROTECT_LIVESTREAM_HEARTBEAT_TIMEOUT = 10000;

// Maximum size, in bytes, of a realtime events websocket message. Event packets are small, so anything larger is rejected and the connection closed.
export const PROTECT_EVENTS_MAX_MESSAGE_SIZE = 1024 * 1024;

// Maximum size, in bytes, of an inflated realtime events frame.
export const PROTECT_EVENTS_MAX_INFLATED_SIZE = 16 * 1024 * 1024;

// Maximum size, in bytes, of a livestream websocket message and of any partial livestream data we buffer: one fragment header plus a 24-bit fragment length.
export const PROTECT_LIVESTREAM_MAX_MESSAGE_SIZE = 4 + 0xffffff;

// Maximum size, in bytes, of a single fMP4 segment we accumulate from livestream fragments before it is complete.
export const PROTECT_LIVESTREAM_MAX_SEGMENT_SIZE = 64 * 1024 * 1024;
