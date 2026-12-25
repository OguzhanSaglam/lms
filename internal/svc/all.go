// Package svc, tüm sunucu servislerinin kaydıdır.
package svc

import (
	p "github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/svc/apigw"
	"github.com/kurum/lms/internal/svc/asset"
	"github.com/kurum/lms/internal/svc/audit"
	"github.com/kurum/lms/internal/svc/dex"
	"github.com/kurum/lms/internal/svc/dlp"
	"github.com/kurum/lms/internal/svc/edr"
	"github.com/kurum/lms/internal/svc/endpoint"
	"github.com/kurum/lms/internal/svc/gateway"
	"github.com/kurum/lms/internal/svc/identity"
	"github.com/kurum/lms/internal/svc/itsm"
	"github.com/kurum/lms/internal/svc/mdm"
	"github.com/kurum/lms/internal/svc/monitoring"
	"github.com/kurum/lms/internal/svc/notification"
	"github.com/kurum/lms/internal/svc/pam"
	"github.com/kurum/lms/internal/svc/patch"
	"github.com/kurum/lms/internal/svc/remote"
	"github.com/kurum/lms/internal/svc/reporting"
	"github.com/kurum/lms/internal/svc/siem"
	"github.com/kurum/lms/internal/svc/software"
	"github.com/kurum/lms/internal/svc/vulnerability"
)

var All = map[string]p.Service{}

func init() {
	for _, s := range []p.Service{identity.Service, gateway.Service, apigw.Service, endpoint.Service, patch.Service, software.Service, itsm.Service, asset.Service, monitoring.Service, siem.Service,
		vulnerability.Service, edr.Service, dlp.Service, dex.Service, mdm.Service, pam.Service, remote.Service, reporting.Service, audit.Service, notification.Service} {
		All[s.Name] = s
	}
}
