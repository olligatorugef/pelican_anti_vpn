<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (!Schema::hasColumn('anti_vpn_detections', 'country')) {
            Schema::table('anti_vpn_detections', function (Blueprint $table) {
                $table->string('country', 2)->nullable()->after('categories')->index();
            });
        }
    }

    public function down(): void
    {
        if (Schema::hasColumn('anti_vpn_detections', 'country')) {
            Schema::table('anti_vpn_detections', function (Blueprint $table) {
                $table->dropIndex(['country']);
                $table->dropColumn('country');
            });
        }
    }
};
