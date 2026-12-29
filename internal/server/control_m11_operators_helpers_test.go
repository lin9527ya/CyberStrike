package server

import (
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func worldCheckin(vrfID, listenerID, implantUUID string) worldmodel.CheckinInput {
	return worldmodel.CheckinInput{
		TraceID: "tr-" + implantUUID, ListenerID: listenerID, VRFID: vrfID, ImplantUUID: implantUUID,
		Report: &pb.CheckinReport{
			ImplantUuid: implantUUID, Hostname: "host-" + implantUUID, OsFamily: "linux", OsBuild: "6.12",
			Arch: "amd64", Username: "op", Uid: 1000, MachineId: "m-" + implantUUID,
			SleepSec: 1, JitterPct: 10, IpAddresses: []string{"127.0.0.1"},
		},
		Now: time.Now().UTC(),
	}
}
