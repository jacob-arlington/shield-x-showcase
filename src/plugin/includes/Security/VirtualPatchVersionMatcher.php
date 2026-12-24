<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

final class VirtualPatchVersionMatcher
{
    public static function matches(string $version, string $constraint): bool
    {
        $version = (string) preg_replace('/^v(?=[0-9])/i', '', trim($version));
        $constraint = trim($constraint);
        if ($version === '' || $constraint === '' || !self::isValidConstraint($constraint)) {
            return false;
        }

        foreach (preg_split('/\s*\|\|\s*/', $constraint) ?: [] as $alternative) {
            $matches = true;
            foreach (preg_split('/\s*,\s*/', trim($alternative)) ?: [] as $clause) {
                if (preg_match('/^(<=|>=|<|>|=)?\s*([0-9][0-9A-Za-z._-]*)$/', trim($clause), $parts) !== 1) {
                    $matches = false;
                    break;
                }
                $operator = $parts[1] !== '' ? $parts[1] : '=';
                if (!self::compare($version, $parts[2], $operator)) {
                    $matches = false;
                    break;
                }
            }
            if ($matches) {
                return true;
            }
        }

        return false;
    }

    /** Compare a version with an advisory. PHP reads 2.0.0 as newer than 2.0, so give both the same number of parts first. */
    public static function compare(string $left, string $right, string $operator): bool
    {
        $pattern = '/^[0-9]+(?:[._+-][0-9]+)*/';
        if (preg_match($pattern, $left, $leftNumbers) === 1 && preg_match($pattern, $right, $rightNumbers) === 1) {
            $difference = preg_match_all('/[._+-]/', $leftNumbers[0]) - preg_match_all('/[._+-]/', $rightNumbers[0]);
            $zeros = str_repeat('.0', abs($difference));
            if ($difference < 0) {
                $left = $leftNumbers[0] . $zeros . substr($left, strlen($leftNumbers[0]));
            } elseif ($difference > 0) {
                $right = $rightNumbers[0] . $zeros . substr($right, strlen($rightNumbers[0]));
            }
        }

        return version_compare($left, $right, $operator);
    }

    public static function isValidConstraint(string $constraint): bool
    {
        $constraint = trim($constraint);
        if ($constraint === '' || strlen($constraint) > 120) {
            return false;
        }

        foreach (preg_split('/\s*\|\|\s*/', $constraint) ?: [] as $alternative) {
            $clauses = preg_split('/\s*,\s*/', trim($alternative)) ?: [];
            if ($clauses === []) {
                return false;
            }
            foreach ($clauses as $clause) {
                if (preg_match('/^(<=|>=|<|>|=)?\s*[0-9][0-9A-Za-z._-]*$/', trim($clause)) !== 1) {
                    return false;
                }
            }
        }

        return true;
    }
}
