package linkedin

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

// Attribute a single-source record before merging it. JSON field names are
// the evidence paths, including nested entries such as experience[1].start.
func Evidence(record any, source, u, method string) []c.Evidence {
	var out []c.Evidence
	var walk func(reflect.Value, string)
	walk = func(v reflect.Value, path string) {
		if v.IsZero() {
			return
		}
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
				if name == "confidence" || name == "evidence" || name == "" {
					continue
				}
				if path != "" {
					name = path + "." + name
				}
				walk(v.Field(i), name)
			}
		case reflect.Map:
			keys := v.MapKeys()
			slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
			for _, k := range keys {
				walk(v.MapIndex(k), path+"."+k.String())
			}
		case reflect.Slice:
			for i := range v.Len() {
				walk(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
			}
		default:
			out = append(out, c.Evidence{Field: path, Value: fmt.Sprint(v.Interface()), Source: source, URL: u, Method: method})
		}
	}
	walk(reflect.ValueOf(record), "")
	return out
}

// Preserve the preferred source's value, including on disagreement. Keep
// both sources' evidence, remapping indexes when a list is combined.
func MergePerson(p *c.Person, other c.Person) {
	if p.Name == "" {
		p.Name = other.Name
	}
	if p.FirstName == "" {
		p.FirstName = other.FirstName
	}
	if p.LastName == "" {
		p.LastName = other.LastName
	}
	if p.Headline == "" {
		p.Headline = other.Headline
	}
	if p.Title == "" {
		p.Title = other.Title
	}
	if p.Company == "" {
		p.Company = other.Company
	}
	if p.Location == "" {
		p.Location = other.Location
	}
	if p.About == "" {
		p.About = other.About
	}
	if p.ImageURL == "" {
		p.ImageURL = other.ImageURL
	}
	if p.LinkedInURL == "" {
		p.LinkedInURL = other.LinkedInURL
	}
	if p.Website == "" {
		p.Website = other.Website
	}
	if p.Followers == 0 {
		p.Followers = other.Followers
	}
	if p.Connections == "" {
		p.Connections = other.Connections
	}
	if len(p.Experience) == 0 {
		p.Experience = other.Experience
	}
	if len(p.Education) == 0 {
		p.Education = other.Education
	}
	for k, v := range other.Profiles {
		if p.Profiles == nil {
			p.Profiles = map[string]string{}
		}
		if p.Profiles[k] == "" {
			p.Profiles[k] = v
		}
	}
	remap := map[string]string{}
	merge := func(name string, dst *[]string, values []string) {
		for i, v := range values {
			j := slices.Index(*dst, v)
			if j < 0 {
				j = len(*dst)
				*dst = append(*dst, v)
			}
			if i != j {
				remap[fmt.Sprintf("%s[%d]", name, i)] = fmt.Sprintf("%s[%d]", name, j)
			}
		}
	}
	merge("same_as", &p.SameAs, other.SameAs)
	merge("emails", &p.Emails, other.Emails)
	merge("skills", &p.Skills, other.Skills)
	merge("languages", &p.Languages, other.Languages)
	for _, ev := range other.Evidence {
		if field := remap[ev.Field]; field != "" {
			ev.Field = field
		}
		p.Evidence = append(p.Evidence, ev)
	}
	p.Confidence = max(p.Confidence, other.Confidence)
}
