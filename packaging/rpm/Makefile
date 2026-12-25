PACKAGE_NAME?=	redborder-reputation

VERSION?=	$(shell cat ../../VERSION 2>/dev/null || echo "0.1.0")

BUILD_NUMBER?= 1

MOCK_CONFIG?=default

RESULT_DIR?=pkgs

SOURCES:
	mkdir -p SOURCES

archive: SOURCES
	cd ../../ && \
	tar --exclude-vcs \
		--exclude='./bin' \
		--exclude='./.cache' \
		--exclude='./packaging/rpm/SOURCES' \
		--exclude='./packaging/rpm/pkgs' \
		--exclude='*.rpm' \
		--transform 's/^\./$(PACKAGE_NAME)-$(VERSION)/' \
		-czf $(CURDIR)/SOURCES/$(PACKAGE_NAME)-$(VERSION).tar.gz .

build_prepare: archive
	mkdir -p $(RESULT_DIR)
	rm -f $(RESULT_DIR)/$(PACKAGE_NAME)*.rpm

srpm: build_prepare
	/usr/bin/mock \
		-r $(MOCK_CONFIG) \
		--define "__version $(VERSION)" \
		--define "__release $(BUILD_NUMBER)" \
		--resultdir=$(RESULT_DIR) \
		--buildsrpm \
		--spec=$(PACKAGE_NAME).spec \
		--sources=SOURCES
	@echo "======= Source RPM now available in $(RESULT_DIR) ======="

rpm: srpm
	/usr/bin/mock \
		-r $(MOCK_CONFIG) \
		--define "__version $(VERSION)" \
		--define "__release $(BUILD_NUMBER)" \
		--resultdir=$(RESULT_DIR) \
		--rebuild $(RESULT_DIR)/$(PACKAGE_NAME)*.src.rpm
	@echo "======= Binary RPMs now available in $(RESULT_DIR) ======="

rpm-local: build_prepare
	rpmbuild -ba \
		--define "_topdir $(CURDIR)" \
		--define "_sourcedir $(CURDIR)/SOURCES" \
		--define "_rpmdir $(CURDIR)/$(RESULT_DIR)" \
		--define "_srcrpmdir $(CURDIR)/$(RESULT_DIR)" \
		--define "__version $(VERSION)" \
		--define "__release $(BUILD_NUMBER)" \
		$(PACKAGE_NAME).spec
	@echo "======= Binary RPMs now available in $(RESULT_DIR) ======="

clean:
	rm -rf SOURCES pkgs BUILD BUILDROOT SRPMS RPMS *.rpm *.tar.gz
	rm -f *.log build.log root.log state.log available_pkgs installed_pkgs

distclean: clean
	rm -rf pkgs/*
