#include "display_report.h"
#include <QCoreApplication>
#include <iostream>

using namespace Linura::ShellClient;
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QString login = "11111111-1111-4111-8111-111111111111:1000:c2:42";
    const auto lock = "session:lock:" + login + ":22222222-2222-4222-8222-222222222222:1";
    const auto topology =
        "display:topology:" + login + ":seat0:33333333-3333-4333-8333-333333333333:3";
    const auto layout =
        "LNDL:1;" + topology + ";0:2:enabled:1920:1080:59940:1250:0:-80:0:-;2:4:disabled;";
    const DisplayReport good{lock,
                             layout,
                             1000,
                             2000,
                             {{0, 2, true, {{1280, 720, 60000}, {1920, 1080, 59940}}, true},
                              {2, 4, true, {{1920, 1080, 60000}}, false}}};
    const auto rows = displayRows(good, 2999, 1000);
    if (rows.size() != 2 || !rows[0].toMap()["summary"].toString().contains("59.940") ||
        rows[0].toMap()["modes"].toStringList().size() != 2 || rows[1].toMap()["powered"].toBool())
        return 1;
    if (!displayRows(good, 3000, 1000).isEmpty() || !displayRows(good, 999, 1000).isEmpty() ||
        !displayRows(good, 1000, 1001).isEmpty())
        return 2;
    for (int test = 0; test < 19; test++) {
        auto report = good;
        auto &first = report.outputs.first();
        switch (test) {
        case 0:
            report.validFor = 2001;
            break;
        case 1:
            report.observed = 0;
            break;
        case 2:
            report.lock.replace(":42:", ":41:");
            break;
        case 3:
            report.layout.replace("seat0", "current");
            break;
        case 4:
            report.layout.replace("0:2:enabled", "0:3:enabled");
            break;
        case 5:
            report.outputs.last().powered = true;
            break;
        case 6:
            first.modes.removeLast();
            break;
        case 7:
            first.modes.append(first.modes.last());
            break;
        case 8:
            report.layout.replace("1250", "4500");
            break;
        case 9:
            report.layout.replace(":-80:", ":-080:");
            break;
        case 10:
            report.outputs.removeLast();
            break;
        case 11:
            report.outputs.last().canDisable = false;
            break;
        case 12:
            report.layout.replace("disabled", "<b>");
            break;
        case 13:
            report.layout.replace(":-;", ":2,4;");
            break;
        case 14:
            report.layout.replace(":-;", ":0,2;");
            break;
        case 15:
            report.layout.replace(":-80:", ":65537:");
            break;
        case 16:
            first.modes.first()[0] = 0;
            break;
        case 17:
            report.layout.replace("1250:0", "1250:8");
            break;
        case 18:
            report.outputs.last().generation = 0;
            break;
        }
        if (!displayRows(report, 1200, 1000).isEmpty()) {
            std::cerr << "unsafe display report " << test;
            return 3;
        }
    }
    const QString id = "request:v010:display-layout:test-1";
    const QString transaction = "transaction:v1:" + QString(64, 'a');
    for (const QString state :
         {"awaiting-confirmation", "indeterminate", "confirmed", "restored", "not-dispatched"}) {
        if (displayHistory(id, id, transaction, topology, state, 42, 1000).isEmpty())
            return 4;
    }
    if (!validDisplayRequest(id) || validDisplayRequest(id + "\n") ||
        validDisplayRequest(id + "--more") ||
        validDisplayRequest("request:v010:session-lock:test") ||
        !displayHistory(id, id + "2", transaction, topology, "confirmed", 42, 1000).isEmpty() ||
        !displayHistory(id, id, transaction, topology, "success", 42, 1000).isEmpty() ||
        !displayHistory(id, id, transaction, topology, "restored", 0, 1000).isEmpty() ||
        !displayHistory(id, id, transaction, topology, "restored", 42, 1001).isEmpty() ||
        !displayHistory(id, id, "transaction:v1:" + QString(64, '0'), topology, "restored", 42,
                        1000)
             .isEmpty())
        return 5;
    return 0;
}
