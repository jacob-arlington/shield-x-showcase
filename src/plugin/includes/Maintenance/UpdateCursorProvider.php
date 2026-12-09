<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Host-provided stable enumeration. Each call must do bounded work and return
 * at most one path. The identity must change whenever the installed tree,
 * package, or intended post-update state changes. Enumeration must include
 * every removed or replaced old file and every package-only file, with its
 * explicit expected post-update existence, digest and ownership/mode. A host
 * provider must hold this view stable through capture and update; a partial
 * listing, symlink, unsupported metadata or unknown intent must fail closed.
 */
interface UpdateCursorProvider
{
    /** @return array{identity:string,cursor:string} */
    public function begin(string $scope): array;

    /** Reject an expired or changed enumeration identity. */
    public function assertCurrent(string $scope, string $identity): void;

    /** @return array{done:bool,cursor:string,path?:string,intent?:array<string,mixed>} */
    public function next(string $scope, string $identity, string $cursor): array;
}
