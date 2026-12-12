<?php

declare(strict_types=1);

namespace CoyoteCert\Endpoints;

use CoyoteCert\DTO\CertificateBundleData;
use CoyoteCert\DTO\OrderData;
use CoyoteCert\Enums\RevocationReason;
use CoyoteCert\Exceptions\AcmeException;
use CoyoteCert\Support\Base64;
use CoyoteCert\Support\OpenSsl;

class Certificate extends Endpoint
{
    // RFC 8555 §7.4.2: the certificate is downloaded as a PEM chain, not JSON
    private const ACCEPT_PEM = 'Accept: application/pem-certificate-chain';

    public function getBundle(OrderData $orderData, ?string $preferredChain = null): CertificateBundleData
    {
        if ($orderData->certificateUrl === null) {
            throw new AcmeException('Order does not have a certificate URL yet.');
        }

        $response = $this->postSigned($orderData->certificateUrl, $orderData->accountUrl, headers: [self::ACCEPT_PEM]);

        if ($response->getHttpResponseCode() !== 200) {
            $this->throwError($response, 'Failed to fetch certificate.');
        }

        $primary = CertificateBundleData::fromResponse($response);

        if ($this->isWanted($primary, $preferredChain)) {
            return $primary;
        }

        // Without a match, the first chain without a P-256 CA key, which browsers stop trusting
        $fallback = OpenSsl::hasP256Key($primary->caBundle) ? null : $primary;

        foreach ($this->parseAlternateLinks($response->getHeaderLine('link')) as $url) {
            $altResponse = $this->postSigned($url, $orderData->accountUrl, headers: [self::ACCEPT_PEM]);

            if ($altResponse->getHttpResponseCode() !== 200) {
                continue;
            }

            $candidate = CertificateBundleData::fromResponse($altResponse);

            if ($this->isWanted($candidate, $preferredChain)) {
                return $candidate;
            }

            $fallback ??= OpenSsl::hasP256Key($candidate->caBundle) ? null : $candidate;
        }

        return $fallback ?? $primary;
    }

    /** The chain leading to $preferredChain, or without a preference any chain without a P-256 CA key. */
    private function isWanted(CertificateBundleData $bundle, ?string $preferredChain): bool
    {
        return $preferredChain !== null
            ? $this->chainMatchesIssuer($bundle, $preferredChain)
            : !OpenSsl::hasP256Key($bundle->caBundle);
    }

    /** @return string[] */
    private function parseAlternateLinks(string $linkHeader): array
    {
        if ($linkHeader === '') {
            return [];
        }

        $urls = [];

        foreach (explode(',', $linkHeader) as $entry) {
            if (preg_match('~<([^>]+)>\s*;\s*rel\s*=\s*["\']?alternate["\']?~i', trim($entry), $m)) {
                $urls[] = $m[1];
            }
        }

        return $urls;
    }

    /**
     * Like certbot's --preferred-chain: the chain matches when its topmost certificate was
     * issued by $preferredChain (Common Name, case-insensitive), i.e. it leads to that root.
     */
    private function chainMatchesIssuer(CertificateBundleData $bundle, string $preferredChain): bool
    {
        if (!preg_match_all('~-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----~', $bundle->fullchain, $matches)) {
            return false;
        }

        $top    = openssl_x509_parse(end($matches[0]));
        $issuer = $top !== false ? ($top['issuer']['CN'] ?? '') : '';

        return strcasecmp(trim($issuer), trim($preferredChain)) === 0;
    }

    public function revoke(string $pem, RevocationReason $reason = RevocationReason::Unspecified): void
    {
        // openssl_x509_parse() validates without the PHP warning openssl_x509_read() emits
        if (
            openssl_x509_parse($pem) === false
            || !preg_match('~-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----~s', $pem, $matches)
        ) {
            throw new AcmeException('Could not parse the certificate.');
        }

        // RFC 8555 §7.6: the DER certificate, base64url-encoded
        $certificate = Base64::urlSafeEncode((string) base64_decode(preg_replace('/\s+/', '', $matches[1]) ?? '', true));

        $revokeUrl  = $this->client->directory()->revoke();
        $accountUrl = $this->client->account()->get()->url;
        $response   = $this->postSigned($revokeUrl, $accountUrl, [
            'certificate' => $certificate,
            'reason'      => $reason->value,
        ]);

        if ($response->getHttpResponseCode() !== 200) {
            $this->throwError($response, 'Failed to revoke certificate.');
        }
    }
}
