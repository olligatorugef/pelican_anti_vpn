<?php

namespace Xolli\AntiVpn\Filament\Admin\Resources\Detections\Pages;

use Filament\Resources\Pages\ListRecords;
use Xolli\AntiVpn\Filament\Admin\Resources\Detections\DetectionResource;
use Xolli\AntiVpn\Filament\Admin\Resources\Detections\Widgets\DetectionStats;

class ListDetections extends ListRecords
{
    protected static string $resource = DetectionResource::class;

    protected function getHeaderWidgets(): array
    {
        return [DetectionStats::class];
    }
}
