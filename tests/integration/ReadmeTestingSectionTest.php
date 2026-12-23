<?php

declare(strict_types=1);

namespace ShieldX\Tests\Integration;

use PHPUnit\Framework\TestCase;

final class ReadmeTestingSectionTest extends TestCase
{
    /**
     * @dataProvider readmeProvider
     */
    public function testReadmeKeepsLocalTestingInstructionsOutOfPublicCopy(string $path): void
    {
        $contents = (string) file_get_contents(dirname(__DIR__, 2) . '/' . $path);

        self::assertStringNotContainsString('== Testing ==', $contents);
        self::assertStringNotContainsString('tests/unit/', $contents);
        self::assertStringNotContainsString('tests/integration/', $contents);
        self::assertStringNotContainsString('tests/fixtures/', $contents);
        self::assertStringNotContainsString('scripts/submission-check.ps1', $contents);
        self::assertStringNotContainsString('wp plugin-check xerotact-shield-x-security --slug=xerotact-shield-x-security --mode=new', $contents);
    }

    public function testRootAndPackagedReadmesStayInSync(): void
    {
        $rootReadme = (string) file_get_contents(dirname(__DIR__, 2) . '/readme.txt');
        $packagedReadme = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/readme.txt');

        self::assertSame($packagedReadme, $rootReadme);
    }

    public function testPublicChangelogFitsTheWordPressOrgParserLimit(): void
    {
        foreach (['readme.txt', 'src/plugin/readme.txt'] as $path) {
            $contents = (string) file_get_contents(dirname(__DIR__, 2) . '/' . $path);
            $start = strpos($contents, '== Changelog ==');
            $end = strpos($contents, '== Upgrade Notice ==');

            self::assertIsInt($start, $path);
            self::assertIsInt($end, $path);
            self::assertGreaterThan($start, $end, $path);
            self::assertLessThanOrEqual(5000, strlen(substr($contents, $start, $end - $start)), $path);
        }
    }

    /**
     * @return array<string,array{string}>
     */
    public function readmeProvider(): array
    {
        return [
            'root readme' => ['readme.txt'],
            'plugin readme' => ['src/plugin/readme.txt'],
        ];
    }
}
