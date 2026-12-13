<?php

namespace App\Http\Middleware;

use App\Models\Order;
use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateApiKey
{
    public function handle(Request $request, Closure $next): Response
    {
        $requestId = (string) Str::uuid();
        $request->headers->set('X-Request-Id', $requestId);

        $ip = $request->ip();

        $failedAuthLimit = (int) config(
            'gateway.api_failed_auth_ip_rate_limit',
            30
        );

        $failedAuthBucket = 'api-failed-auth:'.$ip;

        $key = (string) $request->header('X-Api-Key');
        $secret = (string) $request->header('X-Api-Secret');

        $environment = str_starts_with($key, 'test_key_')
            ? Order::SANDBOX
            : Order::LIVE;

        $keyColumn = $environment === Order::SANDBOX
            ? 'sandbox_api_key'
            : 'api_key';

        $secretColumn = $environment === Order::SANDBOX
            ? 'sandbox_api_secret'
            : 'api_secret';

        $merchant = $key !== ''
            ? User::where($keyColumn, $key)->first()
            : null;

        $expectedSecret = $merchant?->{$secretColumn};

        $secretMatches = $merchant
            && is_string($expectedSecret)
            && $expectedSecret !== ''
            && hash_equals($expectedSecret, $secret);

        if (! $secretMatches) {

            if (RateLimiter::tooManyAttempts(
                $failedAuthBucket,
                $failedAuthLimit
            )) {
                return response()->json([
                    'message' => 'Too many failed authentication attempts. Please try again later.',
                ], 429)
                    ->header(
                        'Retry-After',
                        (string) RateLimiter::availableIn($failedAuthBucket)
                    )
                    ->header(
                        'X-RateLimit-Limit',
                        (string) $failedAuthLimit
                    )
                    ->header('X-RateLimit-Remaining', '0')
                    ->header('X-Request-Id', $requestId);
            }

            RateLimiter::hit($failedAuthBucket, 60);

            $reason = match (true) {
                $key === '' => 'API_KEY_HEADER_MISSING',
                $secret === '' => 'API_SECRET_HEADER_MISSING',
                ! $merchant => 'API_KEY_NOT_FOUND',
                ! $expectedSecret => 'STORED_SECRET_MISSING',
                default => 'API_SECRET_MISMATCH',
            };

            Log::warning('GATEWAY_API_AUTH_FAILED', [
                'request_id' => $requestId,
                'environment' => $environment,
                'reason' => $reason,
                'key_header_present' => $key !== '',
                'secret_header_present' => $secret !== '',
                'key_length' => strlen($key),
                'secret_length' => strlen($secret),
                'merchant_found' => $merchant !== null,
                'stored_secret_present' => ! empty($expectedSecret),
            ]);

            return response()->json([
                'message' => 'Invalid API key or secret.',
            ], 401)
                ->header('X-Request-Id', $requestId);
        }

        if (! $merchant->is_active) {
            return response()->json([
                'message' => 'Merchant account is disabled.',
            ], 403)
                ->header('X-Request-Id', $requestId);
        }

        $request->setUserResolver(fn () => $merchant);

        $request->attributes->set(
            'payment_environment',
            $environment
        );

        $keyLimit = (int) config(
            'gateway.api_key_rate_limit',
            120
        );

        $keyBucket = $environment === Order::LIVE
            ? 'api-key:'.$merchant->id
            : 'api-key:sandbox:'.$merchant->id;

        if (RateLimiter::tooManyAttempts(
            $keyBucket,
            $keyLimit
        )) {
            return response()->json([
                'message' => 'Rate limit exceeded for this API key.',
            ], 429)
                ->header(
                    'Retry-After',
                    (string) RateLimiter::availableIn($keyBucket)
                )
                ->header(
                    'X-RateLimit-Limit',
                    (string) $keyLimit
                )
                ->header('X-RateLimit-Remaining', '0')
                ->header('X-Request-Id', $requestId);
        }

        RateLimiter::hit($keyBucket, 60);

        $ipLimit = (int) config(
            'gateway.api_ip_rate_limit',
            600
        );

        $ipBucket = 'api-ip:'.$request->ip();

        if (RateLimiter::tooManyAttempts(
            $ipBucket,
            $ipLimit
        )) {
            return response()->json([
                'message' => 'Rate limit exceeded for this IP.',
            ], 429)
                ->header(
                    'Retry-After',
                    (string) RateLimiter::availableIn($ipBucket)
                )
                ->header(
                    'X-RateLimit-Limit',
                    (string) $ipLimit
                )
                ->header('X-RateLimit-Remaining', '0')
                ->header('X-Request-Id', $requestId);
        }

        RateLimiter::hit($ipBucket, 60);

        $trackKey = $environment === Order::LIVE
            ? 'api_track:'.$merchant->id
            : 'api_track:sandbox:'.$merchant->id;

        if (! app('cache')->has($trackKey)) {
            app('cache')->put($trackKey, 1, 60);

            DB::table('users')
                ->where('id', $merchant->id)
                ->update([
                    'api_last_used_at' => now(),
                    'api_last_used_ip' => $request->ip(),
                ]);
        }

        $response = $next($request);

        return $response->header(
            'X-Request-Id',
            $requestId
        );
    }
}
