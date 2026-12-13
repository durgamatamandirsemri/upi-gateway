
<?php

namespace App\Http\Middleware;

use App\Models\Order;
use App\Models\User;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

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

            /*
             * Temporary Sandbox Database Diagnostic V2.
             * No raw API keys, secrets, passwords or personal
             * information are written to logs.
             */
            if (
                $environment === Order::SANDBOX
                && $reason === 'API_KEY_NOT_FOUND'
            ) {
                $diagnosticBucket = 'gateway-db-diagnostic:'.$ip;

                if (! RateLimiter::tooManyAttempts(
                    $diagnosticBucket,
                    1
                )) {
                    RateLimiter::hit($diagnosticBucket, 60);

                    $this->logDatabaseDiagnostic(
                        $requestId,
                        $key
                    );
                }
            }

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

    private function logDatabaseDiagnostic(
        string $requestId,
        string $incomingKey
    ): void {
        try {
            $model = new User();
            $connection = $model->getConnection();
            $table = $model->getTable();

            $totalUsers = $connection
                ->table($table)
                ->count();

            $sandboxKeyCount = $connection
                ->table($table)
                ->whereNotNull('sandbox_api_key')
                ->where('sandbox_api_key', '!=', '')
                ->count();

            $liveKeyCount = $connection
                ->table($table)
                ->whereNotNull('api_key')
                ->where('api_key', '!=', '')
                ->count();

            $rawMatch = $connection
                ->table($table)
                ->where('sandbox_api_key', $incomingKey)
                ->exists();

            $writeConnectionMatch = $connection
                ->table($table)
                ->useWritePdo()
                ->where('sandbox_api_key', $incomingKey)
                ->exists();

            $incomingFingerprint = substr(
                hash('sha256', $incomingKey),
                0,
                16
            );

            $rows = $connection
                ->table($table)
                ->select([
                    'id',
                    'role',
                    'is_active',
                    'sandbox_api_key',
                ])
                ->whereNotNull('sandbox_api_key')
                ->orderBy('id')
                ->limit(20)
                ->get();

            $storedKeys = [];

            foreach ($rows as $row) {
                $storedKey = (string) $row->sandbox_api_key;

                $storedKeys[] = [
                    'user_id' => $row->id,
                    'role' => $row->role,
                    'is_active' => (bool) $row->is_active,
                    'key_length' => strlen($storedKey),
                    'key_fingerprint' => substr(
                        hash('sha256', $storedKey),
                        0,
                        16
                    ),
                    'exact_match' => hash_equals(
                        $storedKey,
                        $incomingKey
                    ),
                    'trimmed_match' => hash_equals(
                        trim($storedKey),
                        trim($incomingKey)
                    ),
                ];
            }

            Log::warning('GATEWAY_DATABASE_DIAGNOSTIC_V2', [
                'request_id' => $requestId,
                'database_driver' => $connection->getDriverName(),
                'database_name' => $connection->getDatabaseName(),
                'connection_name' => $connection->getName(),
                'default_connection' => config('database.default'),
                'database_url_present' => ! empty(
                    $connection->getConfig('url')
                ),
                'configuration_cached' => app()->configurationIsCached(),
                'users_table' => $table,
                'total_users' => $totalUsers,
                'sandbox_key_count' => $sandboxKeyCount,
                'live_key_count' => $liveKeyCount,
                'incoming_key_length' => strlen($incomingKey),
                'incoming_key_fingerprint' => $incomingFingerprint,
                'raw_database_match' => $rawMatch,
                'write_connection_match' => $writeConnectionMatch,
                'stored_sandbox_keys' => $storedKeys,
            ]);

        } catch (Throwable $e) {

            Log::warning('GATEWAY_DATABASE_DIAGNOSTIC_ERROR', [
                'request_id' => $requestId,
                'exception_class' => get_class($e),
            ]);
        }
    }
}
